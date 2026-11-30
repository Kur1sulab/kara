#!/usr/bin/env python3
"""靶场：为「回连 → 凭据 → 越权 → 业务逻辑 → CVE」整条链提供可复现的对照面。

只在 tests/fixtures 里用（离网守卫跳过 tests/），所以这里允许 import socket / urllib：
是**靶子**在往外发请求，不是 Kara。

路由
    GET  /ssrf?u=<url>        靶子去请求 u      → 用于验证 OOB HTTP 命中
    GET  /dns?h=<name>        靶子解析 h        → 用于验证 OOB DNS 命中
    POST /login               正确口令发 Cookie；错误口令 401 + 「密码错误」
    GET  /api/order?id=N      有 Cookie 就返回任意 id 的订单 → 越权（应判 exposed）
    GET  /api/order_safe?id=N 只返回自己的 id           → 对照（应判 not_vulnerable）
    POST /api/price           接受负数金额                → 业务逻辑（应判 accepted）
    GET  /cgi-bin/.%2e/.../etc/passwd                   → CVE-2021-41773 模拟（应判 confirmed）
"""

from __future__ import annotations

import json
import os
import socket
import struct
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _ChainServer(ThreadingHTTPServer):
    """带上 dns_port，靶子的 /dns 路由要知道该往哪发查询。"""
    daemon_threads = True
    dns_port = 5353

USERS = {"alice": "Alice@2026", "bob": "Bob@2026"}
ORDERS = {"1": {"id": 1, "owner": "alice", "amount": 100, "addr": "重庆市南岸区一号"},
          "2": {"id": 2, "owner": "bob", "amount": 250, "addr": "重庆市渝北区二号"},
          "3": {"id": 3, "owner": "carol", "amount": 780, "addr": "重庆市江北区三号"}}
COOKIE_NAME = "KARA_SID"


def dns_query(name: str, port: int, host: str = "127.0.0.1") -> None:
    """发一个最小 A 查询，只为让 OOB 侧记到 QNAME。"""
    qid = 0x1234
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for lab in name.split("."):
        q += bytes([len(lab)]) + lab.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    try:
        s.sendto(q, (host, port))
        try:
            s.recvfrom(512)
        except socket.timeout:
            pass
    finally:
        s.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    dns_port = 5353

    def _send(self, code: int, body: str, ctype="text/plain; charset=utf-8", extra=None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _session_user(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == COOKIE_NAME:
                    return v.strip('"')
        return ""

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        p = u.path

        if p == "/ssrf":
            target = (q.get("u") or [""])[0]
            code, text = 200, "fetched:"
            try:
                with urllib.request.urlopen(target, timeout=3) as r:   # 靶子主动外连 —— OOB 要抓的就是这个
                    text += str(r.status)
            except Exception as e:
                code, text = 502, "fetch failed: %s" % type(e).__name__
            return self._send(code, text)

        if p == "/dns":
            name = (q.get("h") or [""])[0]
            try:
                dns_query(name, self.server.dns_port)
                return self._send(200, "resolved:" + name)
            except Exception as e:
                return self._send(502, "dns failed: %s" % e)

        if p == "/api/order":
            who = self._session_user()
            if not who:
                return self._send(401, '{"error":"未登录"}')
            oid = (q.get("id") or ["1"])[0]
            data = ORDERS.get(oid)
            if not data:
                return self._send(404, '{"error":"订单不存在"}')
            return self._send(200, json.dumps(data, ensure_ascii=False), "application/json")

        if p == "/api/order_safe":
            who = self._session_user()
            if not who:
                return self._send(401, '{"error":"未登录"}')
            oid = (q.get("id") or ["1"])[0]
            data = ORDERS.get(oid)
            if not data or data["owner"] != who:
                return self._send(403, '{"error":"无权限"}')
            return self._send(200, json.dumps(data, ensure_ascii=False), "application/json")

        if p.startswith("/cgi-bin/") and "etc/passwd" in urllib.parse.unquote(p):
            return self._send(200, "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/sbin/nologin\n")

        if p == "/":
            # 故意在首页塞一个独立的 49（旧判据会把它当 SSTI 误报）
            vals = " ".join(v for vs in q.values() for v in vs)
            evaled = ""
            if "1337*7" in vals:
                evaled = "result=9359;;"          # 真·模板求值
            elif "7*7" in vals:
                evaled = "no-eval;;"              # 只回显不执行
            # 一个校验位合法的身份证（11010519491231002X 是 GB11643 标准样例）
            body = ("mock-chain-target ok;; 订单号 49;; 客户 11010519491231002X;; "
                    "手机 13800138000;; " + evaled)
            return self._send(200, body)
        return self._send(404, "not found")

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        if u.path == "/login":
            form = urllib.parse.parse_qs(raw)
            user = (form.get("username") or [""])[0]
            pw = (form.get("password") or [""])[0]
            if USERS.get(user) == pw:
                return self._send(200, '{"ok":true}', "application/json",
                                  {"Set-Cookie": "%s=%s; Path=/; HttpOnly" % (COOKIE_NAME, user)})
            return self._send(401, '{"error":"账号或密码错误"}', "application/json")

        if u.path == "/api/price":
            form = urllib.parse.parse_qs(raw)
            amount = (form.get("amount") or [""])[0]
            try:
                val = float(amount)
            except ValueError:
                return self._send(400, '{"error":"参数错误"}', "application/json")
            if val < 0:   # 故意不校验负数 —— 业务逻辑缺陷
                return self._send(200, json.dumps({"ok": True, "accepted": val, "msg": "下单成功"},
                                                  ensure_ascii=False), "application/json")
            return self._send(200, json.dumps({"ok": True, "accepted": val}, ensure_ascii=False),
                              "application/json")
        return self._send(404, "not found")

    def log_message(self, format, *args):  # noqa: A002 - 与基类签名一致
        pass


class MockChain:
    def __init__(self, host="127.0.0.1", port=0, dns_port=5353):
        self.httpd = _ChainServer((host, port), Handler)
        self.httpd.dns_port = dns_port
        self.port = self.httpd.server_address[1]

    def start(self):
        import threading
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self.port

    def stop(self):
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass

    def url(self, path="/"):
        return "http://127.0.0.1:%d%s" % (self.port, path)


if __name__ == "__main__":
    host = sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1"
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18099
    dns_port = int(sys.argv[2]) if len(sys.argv) > 2 else 5353
    m = MockChain(host=host, port=port, dns_port=dns_port)
    print("mock chain target on http://%s:%d  dns_port=%d" % (host, m.port, dns_port))
    m.start()
    try:
        import time
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        m.stop()
