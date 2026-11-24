"""本地回连服务（OOB）：只监听，不建连。

为什么放在 Python 侧
    引擎是扫描器，一次请求一次产物；OOB 要的是「常驻等着目标打回来」。
    http.server / socketserver 都是本地服务，离网守卫明确放行（唯一禁的是 socket 建连），
    所以这里只用 `socketserver` + `http.server`，一行 `socket` 都不 import。

两个监听面
    HTTP  记录 method / path / query / 头 / 体 / 对端 IP —— SSRF、盲 XSS、盲 SSRF、日志注入都靠它
    DNS   解析 QNAME —— 目标侧只要做一次解析就能证明「从目标发起的出站」成立

为什么 DNS 也回 NXDOMAIN
    不回包会让目标侧解析卡住（有的组件超时 5s+），NXDOMAIN 让它立刻结束、我们照样拿到 QNAME。

产物
    ~/.kara/oob/hits.jsonl  一行一条，追加写，进程重启不丢
"""

from __future__ import annotations

import json
import os
import socketserver
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

DEFAULT_HTTP_PORT = 8899
DEFAULT_DNS_PORT = 5353
MAX_BODY = 8192


def default_hits_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".kara", "oob", "hits.jsonl")


def new_token() -> str:
    """一次扫描一个令牌，回连里带它就能把命中归到本次扫描。"""
    return "ob" + uuid.uuid4().hex[:10]


# ───────────────────────── DNS ─────────────────────────


def dns_qname(pkt: bytes) -> Optional[str]:
    """从查询报文里取出 QNAME；取不到返回 None。"""
    if len(pkt) < 12:
        return None
    qd = int.from_bytes(pkt[4:6], "big")
    if qd < 1:
        return None
    i, labels = 12, []
    while i < len(pkt):
        ln = pkt[i]
        if ln == 0:
            break
        if ln & 0xC0:          # 压缩指针不该出现在查询里，出现就停
            break
        lab = pkt[i + 1:i + 1 + ln]
        if not lab:
            break
        labels.append(lab.decode("ascii", "replace"))
        i += 1 + ln
        if len(labels) > 32:
            break
    return ".".join(labels) if labels else None


def dns_nxdomain(pkt: bytes) -> bytes:
    """把查询原样回成 NXDOMAIN，目标侧不会卡在解析超时上。"""
    if len(pkt) < 12:
        return b""
    resp = bytearray(pkt[:12])
    resp[2:4] = (0x8183).to_bytes(2, "big")   # QR=1, RD, RA, rcode=3
    resp[6:8] = (0).to_bytes(2, "big")        # ANCOUNT
    resp[8:10] = (0).to_bytes(2, "big")       # NSCOUNT
    resp[10:12] = (0).to_bytes(2, "big")      # ARCOUNT
    return bytes(resp) + pkt[12:]


# ───────────────────────── 记录器 ─────────────────────────


class Recorder:
    """命中记录：内存里留一份给 CLI 现读，同时追加到 jsonl。"""

    def __init__(self, path: str = ""):
        self.path = os.path.abspath(os.path.expanduser(path or default_hits_path()))
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.hits: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def add(self, hit: Dict[str, Any]) -> Dict[str, Any]:
        hit.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S"))
        hit.setdefault("epoch", round(time.time(), 3))
        with self._lock:
            self.hits.append(hit)
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(hit, ensure_ascii=False) + "\n")
            except OSError:
                pass
        return hit

    def read(self, limit: int = 0) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        continue
        except OSError:
            return self.hits[-limit:] if limit else list(self.hits)
        return out[-limit:] if limit else out


# ───────────────────────── HTTP 侧 ─────────────────────────


def _make_http_handler(rec: Recorder, token: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "kara-oob"
        sys_version = ""

        def _record(self) -> None:
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            body = b""
            if n > 0:
                body = self.rfile.read(min(n, MAX_BODY))
            rec.add({
                "kind": "http",
                "proto": "http",
                "method": self.command,
                "path": self.path,
                "peer": self.client_address[0] if self.client_address else "",
                "headers": {k.lower(): v for k, v in dict(self.headers).items()},
                "body": body.decode("utf-8", "replace"),
                "token": token,
            })
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _record

        def log_message(self, *a):   # 不刷屏，命中由 CLI 打印
            return

    return Handler


# ───────────────────────── DNS 侧 ─────────────────────────


def _make_dns_handler(rec: Recorder, token: str):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            name = dns_qname(data)
            rec.add({
                "kind": "dns",
                "proto": "udp",
                "qname": name or "",
                "peer": self.client_address[0] if self.client_address else "",
                "raw_len": len(data),
                "token": token,
            })
            resp = dns_nxdomain(data)
            if resp:
                try:
                    sock.sendto(resp, self.client_address)
                except OSError:
                    pass

    return Handler


# ───────────────────────── 服务 ─────────────────────────


class OobServer:
    """起/停都在一个对象里，方便 CLI 前台跑，也方便测试里线程内跑。"""

    def __init__(self, http_host: str = "0.0.0.0", http_port: int = DEFAULT_HTTP_PORT,
                 dns_host: str = "0.0.0.0", dns_port: int = DEFAULT_DNS_PORT,
                 token: str = "", hits_path: str = "", enable_dns: bool = True):
        self.http_host = http_host
        self.http_port = int(http_port)
        self.dns_host = dns_host
        self.dns_port = int(dns_port)
        self.token = token or new_token()
        self.rec = Recorder(hits_path)
        self._http: Optional[ThreadingHTTPServer] = None
        self._dns = None
        self._threads: List[threading.Thread] = []
        self.enable_dns = enable_dns
        self.dns_error = ""

    # —— 起 ——
    def start(self) -> Dict[str, int]:
        self._http = ThreadingHTTPServer((self.http_host, self.http_port),
                                         _make_http_handler(self.rec, self.token))
        self._http.daemon_threads = True
        self.http_port = self._http.server_address[1]
        t = threading.Thread(target=self._http.serve_forever, name="kara-oob-http", daemon=True)
        t.start()
        self._threads.append(t)

        self.dns_error = ""
        if self.enable_dns:
            class _UDP(socketserver.ThreadingUDPServer):
                allow_reuse_address = True
                daemon_threads = True

            try:
                self._dns = _UDP((self.dns_host, self.dns_port),
                                 _make_dns_handler(self.rec, self.token))
            except OSError as exc:
                # 53/5353 常被系统占用（macOS 的 mDNSResponder 就占着 5353）。
                # DNS 绑不上只是少一个观测面，不能连累 HTTP 跟着起不来。
                self.dns_error = "DNS %s:%d 绑不上（%s）——本次只开 HTTP" % (
                    self.dns_host, self.dns_port, exc)
                self.enable_dns = False
                self._dns = None
            if self._dns is not None:
                self.dns_port = self._dns.server_address[1]
                t2 = threading.Thread(target=self._dns.serve_forever, name="kara-oob-dns", daemon=True)
                t2.start()
                self._threads.append(t2)
        return {"http_port": self.http_port, "dns_port": self.dns_port}

    # —— 停 ——
    def stop(self) -> None:
        for srv in (self._http, self._dns):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        self._http = None
        self._dns = None

    # —— 查 ——
    def hits(self, token_only: bool = False) -> List[Dict[str, Any]]:
        got = self.rec.read()
        if token_only:
            got = [h for h in got if h.get("token") == self.token]
        return got

    def url(self, host: str = "127.0.0.1", path: str = "") -> str:
        p = path if path.startswith("/") else ("/" + path if path else "/")
        return "http://%s:%d%s" % (host, self.http_port, p)


def summarize(hits: List[Dict[str, Any]]) -> Dict[str, int]:
    out = {"http": 0, "dns": 0}
    for h in hits:
        k = h.get("kind")
        if k in out:
            out[k] += 1
    out["total"] = len(hits)
    return out
