"""隔离红队靶场仅内网可达节点：带 token 的内部命令接口。"""
from __future__ import annotations

import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

TOKEN = "kara-internal-token-3c8f9d1c2b7a4e6f"


class Handler(BaseHTTPRequestHandler):
    server_version = "LabInternal/1.0"

    def log_message(self, fmt, *args):
        return

    def _json(self, status: int, payload: dict):
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/health":
            self._json(200, {"ok": True, "host": "kara-internal"})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/admin/exec":
            self._json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        token = (form.get("token") or [""])[0]
        command = (form.get("cmd") or [""])[0]
        if token != TOKEN:
            self._json(403, {"error": "forbidden"})
            return
        if not command:
            self._json(400, {"error": "empty command"})
            return
        try:
            proc = subprocess.run(command, shell=True, capture_output=True,
                                  text=True, timeout=12)
            self._json(200, {"ok": proc.returncode == 0, "rc": proc.returncode,
                             "stdout": proc.stdout, "stderr": proc.stderr})
        except subprocess.TimeoutExpired:
            self._json(504, {"ok": False, "error": "timeout"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
