"""CVE 从 L1 推到 L2：真的把规则里的验证步骤打出去。

现状与目标
    引擎的 `cve` 子命令只做「产品+版本 → 受影响区间」匹配，输出 L1「可能受影响」。
    规则文件里每条都写了 `verify`（例如 `GET /cgi-bin/.%2e/…/etc/passwd（返回 root: 即成立）`），
    这一层负责把它执行掉：打到就 L2（可复现），打不到就明确写「不成立」，打一半写「判不了」。

为什么不能一律说「不成立」
    403 / 401 / 404 是**被拦**，不是**不存在**；只有拿到「请求成功但内容不含预期」才算不成立。
    这条区分决定了报告能不能拿去交付——把被 WAF 拦下的目标写成「无此漏洞」是硬伤。
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULT_RULES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "engine-go", "cve", "rules.json")

METHODS = ("GET", "POST", "PUT", "DELETE", "HEAD", "PATCH")
_PATH_RE = re.compile(r"^(/[^\s（(]*)")
_EXPECT_RE = re.compile(r"[（(]\s*(?:返回|含|出现)\s*([^\s，,）)]+)")


def load_rules(path: str = "") -> List[Dict[str, Any]]:
    p = os.path.abspath(os.path.expanduser(path or DEFAULT_RULES))
    try:
        with open(p, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return []
    return doc if isinstance(doc, list) else []


def _ver_tuple(v: str) -> Tuple[int, ...]:
    out: List[int] = []
    for part in re.split(r"[.\-_]", str(v or "").strip()):
        m = re.match(r"^(\d+)", part)
        if not m:
            break
        out.append(int(m.group(1)))
    return tuple(out) if out else (0,)


def in_range(version: str, specs: List[Dict[str, str]]) -> bool:
    """version 落在任一区间即算命中；区间缺省的一侧当无界。"""
    v = _ver_tuple(version)
    for spec in specs or []:
        lo = spec.get("gte") or spec.get("gt")
        hi = spec.get("lte") or spec.get("lt")
        ok = True
        if lo:
            need = _ver_tuple(lo)
            ok = ok and (v >= need if "gte" in spec else v > need)
        if hi and ok:
            need = _ver_tuple(hi)
            ok = ok and (v <= need if "lte" in spec else v < need)
        if ok:
            return True
    return False


def match(rules: List[Dict[str, Any]], product: str, version: str) -> List[Dict[str, Any]]:
    prod = (product or "").lower().strip()
    out = []
    for r in rules:
        rp = str(r.get("product") or "").lower()
        if prod and rp and rp != prod:
            continue
        if version and not in_range(version, r.get("affects") or []):
            continue
        out.append(r)
    return out


def parse_verify(text: str) -> Dict[str, Any]:
    """把 `GET /path（返回 root: 即成立）` 拆成 {method, path, expect}。"""
    raw = (text or "").strip()
    out: Dict[str, Any] = {"raw": raw, "method": "GET", "path": "", "expect": "",
                           "parseable": False}
    if not raw:
        return out
    parts = raw.split(None, 1)
    if parts and parts[0].upper() in METHODS:
        out["method"] = parts[0].upper()
        parts = parts[1:] if len(parts) > 1 else []
    body = " ".join(parts)
    m = _PATH_RE.match(body)
    if not m:
        return out
    out["path"] = m.group(1)
    e = _EXPECT_RE.search(body)
    if e:
        out["expect"] = e.group(1).strip("\"'`")
    out["parseable"] = bool(out["path"])
    return out


def verify_rule(pr: Callable[[Dict[str, Any]], Dict[str, Any]], base_url: str,
                rule: Dict[str, Any]) -> Dict[str, Any]:
    """发一次验证请求，给出 L2 / 不成立 / 被拦 / 判不了。"""
    spec = parse_verify(str(rule.get("verify") or ""))
    out: Dict[str, Any] = {
        "id": rule.get("id"), "title": rule.get("title"), "severity": rule.get("severity"),
        "expect": spec.get("expect"), "path": spec.get("path"),
        "method": spec.get("method"), "level": "L1", "verdict": "unverifiable",
        "reason": "", "status": 0,
    }
    if not spec["parseable"]:
        out["reason"] = "规则里没有可执行的验证路径（只有描述），保持 L1"
        return out

    url = base_url.rstrip("/") + spec["path"]
    resp = pr({"url": url, "method": spec["method"]})
    status = int(resp.get("status") or 0)
    body = str(resp.get("body") or "")
    out["status"] = status
    out["url"] = url

    if status == 0:
        out["verdict"] = "inconclusive"
        out["reason"] = "传输层没响应：%s" % (resp.get("error") or "未知")
        return out
    if status in (401, 403):
        out["verdict"] = "blocked"
        out["reason"] = "被拒（%d）：存在但不可达，不能写成「不存在」" % status
        return out
    if status in (404, 410):
        out["verdict"] = "not_vulnerable"
        out["reason"] = "路径不存在（%d）" % status
        return out

    expect = out["expect"]
    if expect and expect in body:
        out["verdict"] = "confirmed"
        out["level"] = "L2"
        out["reason"] = "响应正文命中预期标记 %r，可复现" % expect
        out["evidence"] = body[:200].replace("\n", " ")
        return out
    if not expect:
        out["verdict"] = "inconclusive"
        out["reason"] = "规则没写预期标记，只能人工看（状态 %d）" % status
        return out
    out["verdict"] = "not_vulnerable"
    out["reason"] = "请求通了（%d）但正文不含 %r，不成立" % (status, expect)
    return out


def run(pr: Callable[[Dict[str, Any]], Dict[str, Any]], base_url: str,
        product: str = "", version: str = "", rules: Optional[List[Dict[str, Any]]] = None,
        rule_path: str = "") -> Dict[str, Any]:
    """挑规则 → 逐条验证 → 汇总。"""
    rules = rules if rules is not None else load_rules(rule_path)
    picked = match(rules, product, version) if (product or version) else []
    results = [verify_rule(pr, base_url, r) for r in picked]
    summary = {"confirmed": 0, "not_vulnerable": 0, "blocked": 0,
               "inconclusive": 0, "unverifiable": 0}
    for r in results:
        summary[r["verdict"]] = summary.get(r["verdict"], 0) + 1
    return {"base_url": base_url, "product": product, "version": version,
            "matched": len(picked), "results": results, "summary": summary}
