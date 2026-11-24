"""kara 的链路子命令：oob（本地回连）/ auth（凭据）/ authz（越权·业务逻辑）/ cveverify（CVE 验证）。

为什么是一个新模块而不是塞进 cli.py
    这四条是「把线索推成证据」的动作，和扫描/入库是两条路；请求全都经引擎 replay，
    Python 侧照旧零出站。放一起读起来是一条链，不打断主命令的阅读路径。

一条链的用法（就这四步）
    kara oob start                                  # 先开回连，记下 URL 与令牌
    kara auth    --url .../login --user a --pass b --save s1     # 拿凭据（会话）
    kara authz   --url .../api/order?id={v} --session s1 --ids 2,3  # 用凭据打越权
    kara cveverify --url http://h --product apache_httpd --version 2.4.49
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any, Dict, List

from . import chain as chain_mod
from . import cveverify as cv_mod
from . import oob as oob_mod
from . import probe as probe_mod
from . import scans as sc

SESSION_DIR = os.path.expanduser("~/.kara/sessions")


def _engine(args: argparse.Namespace) -> str:
    return sc.find_engine(getattr(args, "engine", "") or "")


def _prober(args: argparse.Namespace) -> probe_mod.EngineProber:
    eng = _engine(args)
    if not eng:
        raise SystemExit("[x] 找不到引擎：扫描/复验/回连全都跑不了")
    return probe_mod.EngineProber(eng, timeout=int(getattr(args, "timeout", 10) or 10))


def _session_path(name: str) -> str:
    return os.path.join(SESSION_DIR, name if name.endswith(".json") else name + ".json")


def _save_session(name: str, sess: Dict[str, Any]) -> str:
    os.makedirs(SESSION_DIR, exist_ok=True)
    p = _session_path(name)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(sess, f, ensure_ascii=False, indent=1)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return p


def _load_session(name: str) -> Dict[str, Any]:
    p = _session_path(name)
    if not os.path.isfile(p):
        raise SystemExit("[x] 没有这个会话：%s（先跑 kara auth --save %s）" % (p, name))
    with open(p, encoding="utf-8") as f:
        return json.load(f)


# ───────────────────────── oob ─────────────────────────


def cmd_oob(ctx: Any, args: argparse.Namespace) -> int:
    act = (getattr(args, "oob_action", "") or "hits").lower()
    if act == "hits":
        path = args.hits or oob_mod.default_hits_path()
        rec = oob_mod.Recorder(path)
        got = rec.read(limit=int(getattr(args, "last", 20) or 20))
        tok = getattr(args, "token", "") or ""
        if tok:
            got = [h for h in got if h.get("token") == tok]
        if not got:
            print("没有回连记录（%s）" % path)
            return 0
        for h in got:
            if h.get("kind") == "dns":
                print("%s  DNS   %-42s ← %s" % (h.get("ts", ""), h.get("qname", ""), h.get("peer", "")))
            else:
                print("%s  HTTP  %-6s %-42s ← %s" % (h.get("ts", ""), h.get("method", ""),
                                                     h.get("path", ""), h.get("peer", "")))
        s = oob_mod.summarize(rec.read())
        print("\n合计 HTTP %d / DNS %d（文件 %s）" % (s["http"], s["dns"], path))
        return 0

    # start
    srv = oob_mod.OobServer(http_host=args.host, http_port=args.http_port,
                            dns_host=args.host, dns_port=args.dns_port,
                            token=getattr(args, "token", "") or "",
                            hits_path=args.hits or "",
                            enable_dns=not getattr(args, "no_dns", False))
    ports = srv.start()
    print("空境 Kara · 本地回连（只监听，不建连）")
    print("  令牌     %s" % srv.token)
    print("  HTTP     http://%s:%d/" % (args.advertise or "127.0.0.1", ports["http_port"]))
    if getattr(srv, "dns_error", ""):
        print("  DNS      %s" % srv.dns_error)
    elif not getattr(args, "no_dns", False):
        print("  DNS      udp://%s:%d/（解析任意子域都会被记下）" % (args.advertise or "127.0.0.1",
                                                                   ports["dns_port"]))
    print("  记录     %s" % srv.rec.path)
    print("  用法     把这串塞进 SSRF/盲打点，命中后另开一个窗口 kara oob hits 看")
    print("  停止     Ctrl+C（或 --duration 秒后自动停）\n")
    dur = float(getattr(args, "duration", 0) or 0)
    deadline = time.time() + dur if dur > 0 else 0
    seen = 0
    try:
        while True:
            time.sleep(0.4)
            got = srv.rec.hits
            while seen < len(got):
                h = got[seen]
                seen += 1
                if h.get("kind") == "dns":
                    print("  [DNS ] %-44s ← %s" % (h.get("qname", ""), h.get("peer", "")))
                else:
                    print("  [HTTP] %-6s %-44s ← %s" % (h.get("method", ""), h.get("path", ""),
                                                        h.get("peer", "")))
            if deadline and time.time() > deadline:
                break
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
    s = oob_mod.summarize(srv.rec.hits)
    print("\n停止。合计 HTTP %d / DNS %d，记录在 %s" % (s["http"], s["dns"], srv.rec.path))
    return 0


# ───────────────────────── auth ─────────────────────────


def cmd_auth(ctx: Any, args: argparse.Namespace) -> int:
    pr = _prober(args)
    try:
        v = chain_mod.login(pr, args.url, args.user, args.password,
                            mode=getattr(args, "mode", "form"),
                            success_markers=[str(x) for x in args.success.split(",")] if getattr(args, "success", "") else None,
                            fail_markers=[str(x) for x in args.fail.split(",")] if getattr(args, "fail", "") else None,
                            cookie_names=[str(x) for x in args.cookie_name.split(",")] if getattr(args, "cookie_name", "") else None)
    finally:
        pr.close()
    print("凭据验证 · %s" % args.url)
    print("  判定   %s" % v["verdict"])
    print("  理由   %s" % v.get("reason", ""))
    print("  状态   %s → %s" % (v.get("status"), v.get("final_url")))
    if v.get("session"):
        print("  会话   %s" % ", ".join(v["session"].get("headers", {})))
        name = getattr(args, "save", "") or ""
        if name:
            print("  已存   %s" % _save_session(name, v["session"]))
        else:
            print("  提示   加 --save <名字> 存起来，后面 authz 直接 --session <名字>")
    return 0 if v["verdict"] == "success" else 1


# ───────────────────────── authz ─────────────────────────


def cmd_authz(ctx: Any, args: argparse.Namespace) -> int:
    mode = (getattr(args, "authz_mode", "") or "idor").lower()
    sess = None
    if getattr(args, "session", ""):
        sess = _load_session(args.session)
    elif getattr(args, "user", ""):
        pr0 = _prober(args)
        try:
            v = chain_mod.login(pr0, args.login_url or args.url, args.user, args.password,
                                mode=getattr(args, "auth_mode", "form"))
        finally:
            pr0.close()
        if v["verdict"] != "success":
            print("[x] 登录没成功（%s），越权链条无从谈起" % v.get("reason"))
            return 1
        sess = v["session"]

    pr = _prober(args)
    try:
        if mode == "logic":
            res = chain_mod.logic(pr, args.url, method=getattr(args, "method", "POST"),
                                  body_tpl=getattr(args, "body", "") or "",
                                  param=getattr(args, "param", "amount") or "amount",
                                  session=sess,
                                  normal_value=getattr(args, "normal", "1") or "1")
            print("业务逻辑 · %s" % args.url)
            print("  判定   %s" % res["verdict"])
            print("  理由   %s" % res.get("reason", ""))
            for row in res.get("accepted", []):
                print("    [接受] %-4s %-6s %s" % (row["case"], row["value"], row["reason"]))
            for row in res.get("rejected", []):
                print("    [拒绝] %-4s %-6s %s" % (row["case"], row["value"], row["reason"]))
            return 0 if res["verdict"] == "accepted" else 1

        ids = [x.strip() for x in (getattr(args, "ids", "") or "").split(",") if x.strip()]
        if not ids:
            raise SystemExit("[x] --ids 给几个邻近 id，例如 --ids 2,3,4")
        res = chain_mod.idor(pr, args.url, getattr(args, "param", "id") or "id",
                             getattr(args, "own", "") or (ids[0] if ids else "1"),
                             ids, session=sess,
                             marker_re=getattr(args, "marker", "") or "")
    finally:
        pr.close()

    print("越权差分 · %s" % args.url)
    print("  判定   %s" % res["verdict"])
    if res.get("baseline"):
        print("  基线   id=%s 状态 %s" % (res["own"], res["baseline"]["status"]))
    for row in res.get("candidates", []):
        print("    %-8s id=%-6s 状态 %-4s %s" % (row.get("verdict"), row.get("value"),
                                                row.get("status"), row.get("reason", "")))
    if res.get("confirmed"):
        print("\n  命中（L2，需人工复核证据）：")
        for row in res["confirmed"]:
            print("    id=%s  %s" % (row["value"], row.get("snippet", "")))
    return 0 if res["verdict"] == "exposed" else 1


# ───────────────────────── cveverify ─────────────────────────


def cmd_cveverify(ctx: Any, args: argparse.Namespace) -> int:
    pr = _prober(args)
    try:
        out = cv_mod.run(pr, args.url, product=getattr(args, "product", "") or "",
                         version=getattr(args, "version", "") or "",
                         rule_path=getattr(args, "rules", "") or "")
    finally:
        pr.close()
    print("CVE 验证 · %s  产品=%s 版本=%s" % (args.url, out["product"] or "-", out["version"] or "-"))
    if not out["matched"]:
        print("  没匹配到规则（版本不在受影响区间，或产品名对不上）")
        return 0
    print("  匹配 %d 条：" % out["matched"])
    for r in out["results"]:
        tag = {"confirmed": "成立 L2", "not_vulnerable": "不成立", "blocked": "被拒",
               "inconclusive": "判不了", "unverifiable": "不可自动验证"}.get(r["verdict"], r["verdict"])
        print("    %-16s %-6s %s  %s" % (r["id"], tag, r.get("status", ""), r.get("reason", "")))
        if r["verdict"] == "confirmed":
            print("      证据 %s" % r.get("evidence", ""))
    s = out["summary"]
    print("\n  合计 成立 %d / 不成立 %d / 被拒 %d / 判不了 %d / 不可验证 %d"
          % (s.get("confirmed", 0), s.get("not_vulnerable", 0), s.get("blocked", 0),
             s.get("inconclusive", 0), s.get("unverifiable", 0)))
    return 0 if s.get("confirmed") else 1


# ───────────────────────── 注册 ─────────────────────────


def add_subparsers(sub: Any) -> None:
    p = sub.add_parser("oob", help="本地回连：等目标打回来（start / hits）")
    p.add_argument("oob_action", nargs="?", default="hits", choices=["start", "hits"])
    p.add_argument("--host", default="0.0.0.0", help="监听地址（默认 0.0.0.0）")
    p.add_argument("--advertise", default="", help="打印给目标用的地址（默认 127.0.0.1）")
    p.add_argument("--http-port", type=int, default=oob_mod.DEFAULT_HTTP_PORT)
    p.add_argument("--dns-port", type=int, default=oob_mod.DEFAULT_DNS_PORT)
    p.add_argument("--no-dns", action="store_true", help="只开 HTTP，不开 DNS")
    p.add_argument("--token", default="", help="自定义令牌（默认随机）")
    p.add_argument("--hits", default="", help="命中记录路径（默认 ~/.kara/oob/hits.jsonl）")
    p.add_argument("--duration", type=float, default=0, help="跑多少秒后自动停（0=一直跑）")
    p.add_argument("--last", type=int, default=20, help="hits 模式看最近几条")
    p.set_defaults(func=cmd_oob)

    p = sub.add_parser("auth", help="凭据：拿一组账号打登录口，判定成没成")
    p.add_argument("--url", required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--pass", dest="password", required=True)
    p.add_argument("--mode", default="form", choices=["form", "json", "basic"])
    p.add_argument("--success", default="", help="成功标记，逗号分隔")
    p.add_argument("--fail", default="", help="失败/拒绝文案，逗号分隔")
    p.add_argument("--cookie-name", default="", help="只保留这些 Cookie 名，逗号分隔")
    p.add_argument("--save", default="", help="把会话存成这个名字，供 authz --session 用")
    p.add_argument("--timeout", type=int, default=10)
    p.set_defaults(func=cmd_auth)

    p = sub.add_parser("authz", help="越权（IDOR 差分）/ 业务逻辑（异常取值）")
    p.add_argument("authz_mode", nargs="?", default="idor", choices=["idor", "logic"])
    p.add_argument("--url", required=True, help="idor 用 {v} 占位；logic 用固定 URL")
    p.add_argument("--session", default="", help="kara auth --save 存下的会话名")
    p.add_argument("--user", default="", help="或用账号现登（配 --password/--login-url）")
    p.add_argument("--pass", dest="password", default="")
    p.add_argument("--login-url", default="")
    p.add_argument("--auth-mode", default="form", choices=["form", "json", "basic"])
    p.add_argument("--param", default="", help="idor: 参数名（默认 id）；logic: 参数名（默认 amount）")
    p.add_argument("--own", default="", help="idor: 自己的 id（基线）")
    p.add_argument("--ids", default="", help="idor: 邻近 id，逗号分隔")
    p.add_argument("--marker", default="", help="idor: 命中正文的正则（可选）")
    p.add_argument("--method", default="POST", help="logic: HTTP 方法")
    p.add_argument("--body", default="", help="logic: 请求体模板，用 {v} 占位，默认 amount={v}")
    p.add_argument("--normal", default="1", help="logic: 正常取值（基线）")
    p.add_argument("--timeout", type=int, default=10)
    p.set_defaults(func=cmd_authz)

    p = sub.add_parser("cveverify", help="CVE：把规则的验证步骤真打出去（L1 → L2）")
    p.add_argument("--url", required=True, help="目标根地址，例如 http://10.0.0.5:8080")
    p.add_argument("--product", default="", help="产品名，与 rules.json 的 product 对齐")
    p.add_argument("--version", default="", help="版本号，例如 2.4.49")
    p.add_argument("--rules", default="", help="规则文件（默认 engine-go/cve/rules.json）")
    p.add_argument("--timeout", type=int, default=10)
    p.set_defaults(func=cmd_cveverify)
