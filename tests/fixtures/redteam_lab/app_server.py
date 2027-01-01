"""隔离红队靶场入口应用：故意滞后的 ping 命令拼接漏洞，供 Kara redteam-lab 验收。"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOST = "0.0.0.0"
PORT = 8080


class Handler(BaseHTTPRequestHandler):
    server_version = "LabPing/1.0"

    def log_message(self, fmt, *args):
        return

    def _send(self, status: int, body: bytes, ctype: str = "text/plain; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path)
        if p.path == "/health":
            self._send(200, b"ok")
            return
        if p.path == "/ping":
            host = (parse_qs(p.query).get("host") or ["127.0.0.1"])[0]
            command = "ping -c 1 -W 1 " + host
            try:
                proc = subprocess.run(command, shell=True, capture_output=True,
                                      text=True, timeout=4)
                body = (proc.stdout + proc.stderr).encode("utf-8", "replace")
                self._send(200, body or b"ping-done")
            except subprocess.TimeoutExpired:
                self._send(504, b"timeout")
            return
        self._send(404, b"not found")


def main():
    # Container entrypoint starts cron as root; the web worker itself drops to uid 1000.
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(1000)
        os.setuid(1000)
        os.chdir("/app")
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
