#!/usr/bin/env python3
"""离网守门：静态检查交付物的出站能力。

为什么不跟 check_zero_deps.py 合并：
    那个脚本守的是「不装第三方包」，靠 sys.stdlib_module_names 白名单放行。
    但标准库里本身就有一整套出站工具——urllib.request、http.client、
    smtplib、ftplib、socket——它们全在标准库里，零依赖检查一律放行，
    照样能把数据发出去。

    空境是扫描器：请求目标是它的本职，所以这里守的不是「一个包都不发」，
    而是「只朝目标发，不朝第三方发」——没有遥测、没有云查杀、没有更新检查。
    Python 侧的 probe_scheme 只对用户给的目标握手。Go 侧检查调用点上能
    确定的主机，不做数据流分析，也不把动态参数等同于已验证的用户输入。

检查：
    A. Python：出站模块 import（含标准库出站模块）
    B. Python 与脚本：调用外部下载器
    C. 前端：HTML/CSS/JS 引用任何非回环的外部资源
    D. Go：engine-go/ 的硬编码非回环目标和外部下载器，排除 *_test.go、vendor/、.git/
       放行：net.Dial("tcp", target)、http.Get("http://[::1]:8000/")
       拦截：net.Dial("tcp", "192.0.2.10:443")、http.Get("https://updates.example/")、
             exec.Command("curl", "https://updates.example/data")

退出码 0 = 未命中规则，1 = 发现出站能力。
"""

from __future__ import annotations

import ast
import ipaddress
import os
import pathlib
import re
import sys
from urllib.parse import urlsplit

ROOT = pathlib.Path(__file__).resolve().parent.parent

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "build", "dist"}

# 测试自身可以 import 任何东西（它不随交付物运行）；
# 本文件自己也不检查自己——里面写满了 curl/wget 这些字面量。
SKIP_PREFIX = ("tests/",)
SKIP_FILES = {"tools/check_offline.py"}

# ── A. 出站模块黑名单 ────────────────────────────────────────────────
# 标准库里能往外发东西的，一个都不能留
BANNED_MODULES = {
    "urllib.request",
    "urllib.error",
    "http.client",       # 注意：http.server（本地服务）是允许的
    "smtplib",
    "ftplib",
    "telnetlib",
    "poplib",
    "imaplib",
    "nntplib",
    "xmlrpc.client",
    "socket",            # 裸 socket 一律禁（唯一例外见 ALLOW_MODULES）
    # 第三方出站库再列一遍：zero_deps 已经拦了，这里双保险
    "requests",
    "httpx",
    "aiohttp",
    "urllib3",
    "websocket",
    "websockets",
    "paramiko",
    "pycurl",
}

# 允许的例外：文件 → 模块。只为「对目标握手」开这一个口子，别的文件照样拦。
ALLOW_MODULES = {
    "vc/cli.py": {"socket"},
    # 仅由 redteam-lab 计划下发到隔离靶机运行的 payload；回连地址来自受签计划。
    "vc/redteam_agent.py": {"urllib.request", "urllib.error"},
}

# ── B. 子进程外部下载器 ──────────────────────────────────────────────
BANNED_BINARIES = [
    "curl",
    "wget",
    "ncat",
    "aria2c",
    "Invoke-WebRequest",
    "Invoke-RestMethod",
    "DownloadString",
    "DownloadFile",
]
SHELL_DOWNLOADER = re.compile(
    rf"(?:^|[|&;])\s*(?:[^\s\"'|&;]+[/\\])?"
    rf"({'|'.join(map(re.escape, BANNED_BINARIES))})(?:\.exe)?(?=\s|$)",
    re.I,
)

# ── C. 前端外链 ──────────────────────────────────────────────────────
LOOPBACK = re.compile(r"^(?:https?://)?(?:127\.0\.0\.1|localhost|\[::1\]|::1)(?::\d+)?(?:/|$)")

FRONTEND_PATTERNS = [
    # <script src="http...">  —— 离线环境直接白屏
    (re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["'](https?://[^"']+)""", re.I), "script src"),
    # <link href="http...">   —— CSS / 字体 / 图标
    (re.compile(r"""<link\b[^>]*\bhref\s*=\s*["'](https?://[^"']+)""", re.I), "link href"),
    # @import url(http...)    —— CSS 里的远程样式
    (re.compile(r"""@import\s+(?:url\()?["']?(https?://[^"')\s]+)""", re.I), "@import"),
    # CSS url(http...)
    (re.compile(r"""url\(\s*["']?(https?://[^"')]+)""", re.I), "css url()"),
    # fetch("http...")
    (re.compile(r"""\bfetch\s*\(\s*[`"'](https?://[^`"'$]+)""", re.I), "fetch"),
    # XMLHttpRequest.open("GET", "http...")
    (re.compile(r"""\.open\s*\(\s*[`"'][A-Za-z]+[`"']\s*,\s*[`"'](https?://[^`"']+)""", re.I), "xhr.open"),
    # <img src="http..."> / <iframe src="http...">
    (re.compile(r"""<(?:img|iframe|video|audio|source)\b[^>]*\bsrc\s*=\s*["'](https?://[^"']+)""", re.I), "媒体外链"),
    # new WebSocket("ws...")
    (re.compile(r"""new\s+WebSocket\s*\(\s*[`"'](wss?://[^`"']+)""", re.I), "WebSocket"),
]

FRONTEND_EXT = {".html", ".htm", ".css", ".js", ".mjs", ".svg"}
CODE_EXT = {".py", ".sh", ".bash", ".bat", ".cmd", ".ps1"}


def iter_files(exts: set[str]) -> list[pathlib.Path]:
    out = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in exts:
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        rel = p.relative_to(ROOT).as_posix()
        if rel.startswith(SKIP_PREFIX) or rel in SKIP_FILES:
            continue
        out.append(p)
    return out


def module_name_of(node: ast.AST) -> list[tuple[str, int]]:
    """取出 import 的完整模块名（不只顶层，避免 urllib.request 被 urllib 掩盖）。"""
    found: list[tuple[str, int]] = []
    if isinstance(node, ast.Import):
        for a in node.names:
            found.append((a.name, node.lineno))
    elif isinstance(node, ast.ImportFrom):
        if node.level:            # 相对 import，自家模块
            return []
        if node.module:
            found.append((node.module, node.lineno))
    return found


def scan_python(path: pathlib.Path) -> list[str]:
    problems: list[str] = []
    # as_posix：ALLOW_MODULES 的键是字符串，纯 Path 查表永远查不到
    rel = path.relative_to(ROOT).as_posix()
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=str(path))
    except SyntaxError as exc:
        return [f"  {rel}: 语法错误，无法检查 ({exc})"]

    for node in ast.walk(tree):
        for name, line in module_name_of(node):
            # 精确匹配 + 父模块匹配（urllib.request.sub → urllib.request）
            hit = None
            for banned in BANNED_MODULES:
                if name == banned or name.startswith(banned + "."):
                    hit = banned
                    break
            if hit and hit in ALLOW_MODULES.get(rel, set()):
                hit = ""          # 文件级例外：vc/cli.py 的 probe_scheme 只对目标握手
            if hit:
                problems.append(f"  {rel}:{line}  import {name}（出站模块 {hit}）")

    # 子进程调外部下载器：扫源码文本，因为命令往往是拼接出来的字面量
    text = path.read_text(encoding="utf-8", errors="replace")
    for line_no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for binary in BANNED_BINARIES:
            if binary in line and ("subprocess" in line or "os.system" in line or "Popen" in line or "call(" in line or "run(" in line):
                problems.append(f"  {rel}:{line_no}  疑似子进程调用 {binary}")
    return problems


def scan_shell(path: pathlib.Path) -> list[str]:
    problems: list[str] = []
    rel = path.relative_to(ROOT)
    text = path.read_text(encoding="utf-8", errors="replace")
    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("#") or stripped.startswith("::"):
            continue
        # 参数可以直接是 URL；不要求存在选项或引号。
        if match := SHELL_DOWNLOADER.search(stripped):
            problems.append(f"  {rel}:{line_no}  调用 {match[1]}")
    return problems


def scan_frontend(path: pathlib.Path) -> list[str]:
    problems: list[str] = []
    rel = path.relative_to(ROOT)
    text = path.read_text(encoding="utf-8", errors="replace")
    for pattern, label in FRONTEND_PATTERNS:
        for m in pattern.finditer(text):
            url = m.group(1)
            if LOOPBACK.match(url):
                continue
            line_no = text[: m.start()].count("\n") + 1
            problems.append(f"  {rel}:{line_no}  {label} → {url}")
    return problems


# ── D. Go 出站 API / 子进程外部下载器 ──────────────────────────────
# 注释和字面量单独匹配，避免把 URL 中的 // 当注释，或把字符串中的示例当代码。
GO_TOKENS = re.compile(
    r'(?P<comment>//[^\n]*|/\*[\s\S]*?(?:\*/|\Z))'
    r'''|"(?:\\[^\n]|[^"\\\n])*"|`[^`]*`|'(?:\\[^\n]|[^'\\\n])*'|\w+|[^\s]'''
)
GO_PACKAGES = {"net": "net", "net/http": "http", "os/exec": "exec"}
GO_GROUPS = {"(": ")", "[": "]", "{": "}"}
# 参数位置从 0 开始。Do 接收已构造的 Request，只在 NewRequest 等构造点检查 URL。
GO_HTTP_METHODS = dict.fromkeys(("Get", "Head", "Post", "PostForm"), 0)
GO_NETWORK_CALLS = {
    "http.Get": 0, "http.Head": 0, "http.Post": 0, "http.PostForm": 0,
    "http.NewRequest": 1, "http.NewRequestWithContext": 2,
    "net.Dial": 1, "net.DialTimeout": 1,
}
GO_RECEIVERS = {
    "http.Client": GO_HTTP_METHODS,
    "http.DefaultClient": GO_HTTP_METHODS,
    "net.Dialer": {"Dial": 1, "DialContext": 2},
}
# Go 中 os/exec 的调用按 Python 子进程规则处理：只有命令字面量是外部下载器时
# 才点名；普通本地进程（例如 git）不因 import 本身触发离网违规。
GO_COMMANDS = {"exec.Command": 0, "exec.CommandContext": 1}
GO_DOWNLOADER = re.compile(
    rf"(?<![\w-])({'|'.join(map(re.escape, BANNED_BINARIES))})(?:\.exe)?(?![\w-])",
    re.I,
)


def iter_go_files() -> list[pathlib.Path]:
    paths = []
    for directory, dirs, files in os.walk(ROOT / "engine-go"):
        dirs[:] = [name for name in dirs if name not in {"vendor", ".git"}]
        for name in files:
            path = pathlib.Path(directory) / name
            if name.endswith(".go") and not name.endswith("_test.go") and path.is_file():
                paths.append(path)
    return sorted(paths)


def go_group_ends(tokens: list[str]) -> dict[int, int]:
    """只配对括号，不解析 Go 语法；字面量和注释不参与括号配对。"""
    stack: list[tuple[int, str]] = []
    ends: dict[int, int] = {}
    for pos, token in enumerate(tokens):
        if token in GO_GROUPS:
            stack.append((pos, GO_GROUPS[token]))
        elif token in GO_GROUPS.values():
            if stack and stack[-1][1] == token:
                ends[stack.pop()[0]] = pos
            else:
                stack.clear()
    return ends


def go_import_entries(tokens: list[str], ends: dict[int, int]) -> list[tuple[str, str, int]]:
    """返回 (本地别名, 标准包名, 包字符串 token 位置)。"""
    entries = []
    for i, token in enumerate(tokens[:-1]):
        if token != "import":
            continue
        start = i + 1
        if start >= len(tokens):
            continue
        if tokens[start] == "(":
            end = ends.get(start, start)
            pos = start + 1
        elif start + 1 < len(tokens) and tokens[start + 1][0] in '\"`':
            # import alias "path"
            end = start + 2
            pos = start
        else:
            end = start + 1
            pos = start
        pending = ""
        while pos < min(end, len(tokens)):
            part = tokens[pos]
            if part[0] not in '"`':
                pending = "" if part in {";", "("} else part
                pos += 1
                continue
            package = GO_PACKAGES.get(go_unquote(part))
            if package:
                entries.append((pending or package, package, pos))
            pending = ""
            pos += 1
    return entries


def go_import_aliases(tokens: list[str], ends: dict[int, int]) -> dict[str, str]:
    """返回 Go 包导入的本地别名；标准别名和显式别名均支持。"""
    return {alias: package for alias, package, _ in go_import_entries(tokens, ends)}


def go_args(tokens: list[str], ends: dict[int, int], opening: int) -> list[list[str]]:
    if opening not in ends or tokens[opening] != "(":
        return []
    args = []
    start = pos = opening + 1
    end = ends[opening]
    while pos < end:
        if tokens[pos] == ",":
            args.append(tokens[start:pos])
            start = pos + 1
        pos = ends.get(pos, pos) + 1
    if start < end:
        args.append(tokens[start:end])
    return args


GO_ESCAPE = re.compile(rb'\\([0-7]{3}|x[\da-fA-F]{2}|u[\da-fA-F]{4}|U[\da-fA-F]{8}|[abfnrtv"\\])')
GO_SIMPLE_ESCAPES = dict(zip(b'abfnrtv"\\', b'\a\b\f\n\r\t\v"\\'))
GO_FIXED_AUTHORITY = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?//[^/?#]*[/?#]", re.I)


def go_unquote(token: str) -> str:
    value = token[1:-1]
    if token.startswith("`"):
        return value.replace("\r", "")

    def unescape(match: re.Match[bytes]) -> bytes:
        escape = match[1]
        if len(escape) == 1:
            return bytes([GO_SIMPLE_ESCAPES[escape[0]]])
        if escape[:1] in (b"u", b"U"):
            return chr(int(escape[1:], 16)).encode()
        n = int(escape[1:], 16) if escape.startswith(b"x") else int(escape, 8)
        return bytes([n])

    try:
        return GO_ESCAPE.sub(unescape, value.encode()).decode(errors="surrogateescape")
    except ValueError:
        return value  # Malformed source is the Go compiler's responsibility.


def go_string_prefix(tokens: list[str]) -> tuple[str, bool]:
    """Read leading string literals joined by +; bool means the entire value is static."""
    ends = go_group_ends(tokens)

    def consume(start: int, end: int) -> tuple[str, bool]:
        parts = []
        while start < end:
            token = tokens[start]
            if token[0] in '"`':
                parts.append(go_unquote(token))
                start += 1
            elif token == "(" and start in ends:
                close = ends[start]
                part, complete = consume(start + 1, close)
                parts.append(part)
                if not complete:
                    break
                start = close + 1
            else:
                break
            if start == end:
                return "".join(parts), True
            if tokens[start] != "+":
                return "", False
            start += 1
        return "".join(parts), False

    return consume(0, len(tokens))


def go_string(tokens: list[str]) -> str:
    value, complete = go_string_prefix(tokens)
    return value if complete else ""


def go_http_host(target: list[str]) -> str:
    prefix, complete = go_string_prefix(target)
    # A dynamic path is fine, but does not make a fixed authority dynamic.
    if not complete and not GO_FIXED_AUTHORITY.match(prefix):
        return ""
    try:
        return urlsplit(prefix).hostname or ""
    except ValueError:
        return ""


def go_dial_host(target: list[str], aliases: dict[str, str]) -> str:
    ends = go_group_ends(target)
    while target and target[0] == "(" and ends.get(0) == len(target) - 1:
        target = target[1:-1]
        ends = go_group_ends(target)
    if (len(target) >= 5 and aliases.get(target[0]) == "net"
            and target[1:4] == [".", "JoinHostPort", "("] and ends.get(3) == len(target) - 1):
        args = go_args(target, ends, 3)
        return go_string(args[0]) if len(args) == 2 else ""
    prefix, complete = go_string_prefix(target)
    if prefix.startswith("["):
        host, close, port = prefix[1:].partition("]")
        return host if close and (port.startswith(":") or (complete and not port)) else ""
    if prefix.count(":") > 1:
        return prefix if complete else ""  # Bare IPv6 for IP networks.
    host, sep, _ = prefix.partition(":")
    return host if (sep or complete) and re.fullmatch(r"[\w.-]+", host) else ""


def go_is_loopback(host: str) -> bool:
    if host.lower() in {"localhost", "localhost."}:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


def go_assigned_name(tokens: list[str], index: int) -> str:
    """取 `client := &http.Client{}` / `client = http.DefaultClient` 的左值。"""
    pos = index - 1
    if pos >= 0 and tokens[pos] == "&":
        pos -= 1
    if pos < 0 or tokens[pos] != "=":
        return ""
    pos -= 1
    if pos >= 0 and tokens[pos] == ":":
        pos -= 1
    if pos >= 0 and re.fullmatch(r"[A-Za-z_]\w*", tokens[pos]) and tokens[pos] != "_":
        return tokens[pos] if pos == 0 or tokens[pos - 1] != "." else ""
    return ""


def go_receiver_types(tokens: list[str], aliases: dict[str, str], ends: dict[int, int]) -> dict[str, str]:
    """收集常见的 Client/Dialer 赋值及显式 var 声明，不做 Go 类型推断。"""
    receivers = {}
    for i, token in enumerate(tokens[:-2]):
        if tokens[i + 1] != "." or (i > 0 and tokens[i - 1] == "."):
            continue
        receiver_type = f"{aliases.get(token)}.{tokens[i + 2]}"
        if receiver_type not in GO_RECEIVERS:
            continue
        following = i + 3
        if receiver_type == "http.DefaultClient" or tokens[following:following + 1] == ["{"]:
            after_value = ends.get(following, following - 1) + 1
            if tokens[after_value:after_value + 1] != ["."]:
                name = go_assigned_name(tokens, i)
                if name:
                    receivers[name] = receiver_type
        pos = i - 2 if i > 0 and tokens[i - 1] == "*" else i - 1
        if pos >= 1 and tokens[pos - 1] == "var" and re.fullmatch(r"[A-Za-z_]\w*", tokens[pos]):
            receivers[tokens[pos]] = receiver_type
    return receivers


def scan_go(path: pathlib.Path) -> list[str]:
    rel = path.relative_to(ROOT).as_posix()
    text = path.read_text(encoding="utf-8", errors="replace")
    lexemes = [m for m in GO_TOKENS.finditer(text) if m.lastgroup != "comment"]
    tokens = [m[0] for m in lexemes]
    ends = go_group_ends(tokens)
    aliases = go_import_aliases(tokens, ends)
    receiver_types = go_receiver_types(tokens, aliases, ends)
    problems = []

    def append(rule: str, token_index: int) -> None:
        line_no = text.count("\n", 0, lexemes[token_index].start()) + 1
        problems.append(f"  {rel}:{line_no}  {rule}")

    def check_target(rule: str, index: int, opening: int, position: int) -> None:
        args = go_args(tokens, ends, opening)
        if position >= len(args):
            return
        if rule.startswith("net."):
            if go_string(args[position - 1]) in {"unix", "unixgram", "unixpacket"}:
                return
            host = go_dial_host(args[position], aliases)
        else:
            host = go_http_host(args[position])
        if host and not go_is_loopback(host):
            append(f"{rule}（硬编码非回环目标 {host!r}）", index)

    for i, token in enumerate(tokens[:-2]):
        if tokens[i + 1] != "." or (i > 0 and tokens[i - 1] == "."):
            continue
        package = aliases.get(token)
        member = tokens[i + 2]
        opening = i + 3
        if package is None:
            receiver = receiver_types.get(token)
            if receiver is not None and member in GO_RECEIVERS[receiver]:
                check_target(f"{receiver}.{member}", i, opening, GO_RECEIVERS[receiver][member])
            continue
        rule = f"{package}.{member}"

        if rule in GO_COMMANDS:
            args = go_args(tokens, ends, opening)
            hit = next((m for arg in args[GO_COMMANDS[rule]:]
                        if (m := GO_DOWNLOADER.search(go_string(arg)))), None)
            if hit:
                append(f"{rule}（疑似子进程调用 {hit[1]}）", i)
            continue

        if rule in GO_NETWORK_CALLS:
            check_target(rule, i, opening, GO_NETWORK_CALLS[rule])
            continue

        if rule not in GO_RECEIVERS:
            continue
        # http.DefaultClient.Get(...) / (&net.Dialer{...}).Dial(...)
        dot = opening
        if rule != "http.DefaultClient":
            if tokens[dot:dot + 1] != ["{"] or dot not in ends:
                continue
            dot = ends[dot] + 1
        if tokens[dot:dot + 1] == [")"]:
            dot += 1
        if dot + 2 < len(tokens) and tokens[dot] == ".":
            method = tokens[dot + 1]
            position = GO_RECEIVERS[rule].get(method)
            if position is not None:
                check_target(f"{rule}.{method}", i, dot + 2, position)

    return problems


def main() -> int:
    py_files = iter_files({".py"})
    sh_files = iter_files(CODE_EXT - {".py"})
    fe_files = iter_files(FRONTEND_EXT)
    go_files = iter_go_files()
    py_problems = [p for path in py_files for p in scan_python(path)]
    sh_problems = [p for path in sh_files for p in scan_shell(path)]
    fe_problems = [p for path in fe_files for p in scan_frontend(path)]
    go_problems = [p for path in go_files for p in scan_go(path)]
    problems = py_problems + sh_problems + fe_problems + go_problems
    summary = (
        f"{len(py_files)} 个 Python 文件、{len(sh_files)} 个脚本、"
        f"{len(fe_files)} 个前端文件、{len(go_files)} 个 Go 文件；"
        f"Python 违规 {len(py_problems)} 条 / Go 违规 {len(go_problems)} 条 / "
        f"脚本违规 {len(sh_problems)} 条 / 前端违规 {len(fe_problems)} 条"
    )
    if problems:
        print("✗ 发现出站能力（离线环境里这些会让功能失效或触发违规外连）：")
        for line in problems:
            print(line)
        print("\n请逐条核查：空境只允许访问用户指定的目标和回环地址，不允许第三方外联。")
        print(f"扫描汇总：{summary}")
        return 1

    print(f"✓ 通过：{summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
