"""凭据 → 越权 → 业务逻辑：把「扫到的线索」推成「可复现的判定」。

三条硬规矩（写进代码，不靠自觉）
    1. 所有请求走引擎 replay（`EngineProber`）。Python 侧零出站，离网守卫不用开新口子。
    2. 判定只输出三档：成立 / 不成立 / 判不了。**判不了就是判不了**，不拿「没报错」当成立。
    3. 越权只做「同一账号拿自己的 id 与邻近 id 对照」的差分，不做批量拖库；
       命中一律标 L2（需人工复核证据），不冒充 L3。

判定为什么看三样
    状态码 + 正文指纹 + 否定标记。只看状态码会把「200 但返回首页」判成越权（史上最经典的假阳性）。
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable, Dict, List, Optional

# 常见的「被拒」文案：命中这些一律判 denied，避免把统一错误页当成功
DENY_MARKERS = [
    "无权限", "没有权限", "权限不足", "未授权", "请先登录", "请登录", "登录超时",
    "access denied", "forbidden", "unauthorized", "not authorized", "permission denied",
    "invalid token", "token invalid", "session expired",
]
# 常见的「参数被拒」文案（业务逻辑用）
REJECT_MARKERS = [
    "不能为空", "格式错误", "参数错误", "参数不合法", "金额必须", "必须大于", "无效的",
    "invalid", "must be", "out of range", "bad request", "校验失败",
]


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def _loh(d: Dict[str, str]) -> Dict[str, str]:
    return {str(k).lower(): str(v) for k, v in dict(d or {}).items()}


def _has_any(text: str, markers: List[str]) -> str:
    low = (text or "").lower()
    for m in markers:
        if m.lower() in low:
            return m
    return ""


class Session:
    """一次登录留下的东西：Cookie / Authorization / 自定义头。"""

    def __init__(self, headers: Optional[Dict[str, str]] = None, user: str = ""):
        self.headers: Dict[str, str] = dict(headers or {})
        self.user = user

    def with_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = dict(self.headers)
        h.update(extra or {})
        return h

    def as_dict(self) -> Dict[str, Any]:
        return {"user": self.user, "headers": dict(self.headers)}


# ───────────────────────── 1. 凭据 ─────────────────────────


def login(pr: Callable[[Dict[str, Any]], Dict[str, Any]], url: str,
          user: str, password: str, mode: str = "form",
          success_markers: Optional[List[str]] = None,
          fail_markers: Optional[List[str]] = None,
          cookie_names: Optional[List[str]] = None) -> Dict[str, Any]:
    """拿一组凭据去打登录口，返回 {verdict, session, evidence}。

    mode:
        form   application/x-www-form-urlencoded，字段 username/password
        json   application/json，字段 username/password
        basic  Authorization: Basic
    """
    import base64

    headers: Dict[str, str] = {}
    body = ""
    m = (mode or "form").lower()
    if m == "json":
        headers["Content-Type"] = "application/json"
        body = json.dumps({"username": user, "password": password})
    elif m == "basic":
        raw = ("%s:%s" % (user, password)).encode()
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
    else:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = "username=%s&password=%s" % (user, password)

    resp = pr({"url": url, "method": "POST", "body": body, "headers": headers})
    status = int(resp.get("status") or 0)
    text = str(resp.get("body") or "")
    rh = _loh(resp.get("headers") or {})
    final = str(resp.get("url") or url)

    out: Dict[str, Any] = {
        "user": user, "url": url, "mode": m,
        "status": status, "final_url": final, "error": resp.get("error") or "",
        "verdict": "error", "reason": "", "session": None,
    }
    if status == 0:
        out["reason"] = "传输层没拿到响应：%s" % (resp.get("error") or "未知")
        return out

    deny = _has_any(text, fail_markers or DENY_MARKERS)
    ok = _has_any(text, success_markers or [])

    # 会话凭据：Set-Cookie / Authorization 回显
    sess_headers: Dict[str, str] = {}
    sc = rh.get("set-cookie", "")
    if sc:
        names = cookie_names or []
        keep = []
        for part in sc.split(","):
            kv = part.split(";")[0].strip()
            if "=" not in kv:
                continue
            k = kv.split("=", 1)[0].strip()
            if not names or k in names:
                keep.append(kv)
        if keep:
            sess_headers["Cookie"] = "; ".join(keep)
    if rh.get("authorization"):
        sess_headers["Authorization"] = rh["authorization"]

    if ok and not deny:
        out["verdict"] = "success"
        out["reason"] = "命中成功标记：%s" % ok
    elif deny:
        out["verdict"] = "denied"
        out["reason"] = "命中拒绝文案：%s" % deny
    elif sess_headers.get("Cookie") or sess_headers.get("Authorization"):
        out["verdict"] = "success"
        out["reason"] = "拿到了会话凭据（%s），未命中拒绝文案" % ", ".join(sess_headers)
    elif status in (301, 302, 303, 307, 308) and final != url:
        out["verdict"] = "ambiguous"
        out["reason"] = "登录后跳转到 %s，但没有会话凭据，需人工确认" % final
    elif status == 200 and "/login" not in final and final != url:
        out["verdict"] = "ambiguous"
        out["reason"] = "页面变了但无会话凭据，需人工确认"
    else:
        out["verdict"] = "denied"
        out["reason"] = "状态 %d 且无会话凭据、无成功标记" % status

    if out["verdict"] == "success":
        out["session"] = Session(sess_headers, user).as_dict()
    return out


# ───────────────────────── 2. 越权 ─────────────────────────


def idor(pr: Callable[[Dict[str, Any]], Dict[str, Any]], url_tpl: str,
         param: str, own_value: str, candidates: List[str],
         session: Optional[Dict[str, Any]] = None,
         marker_re: str = "") -> Dict[str, Any]:
    """同一凭据下，把自己的 id 换成就邻近 id，看是否拿到别人的数据。

    url_tpl 用 `{v}` 占位，例如 http://h/api/order?id={v}
    判定（差分三看）：
        状态码相同 + 正文指纹不同 + 未命中拒绝标记  → exposed（L2，需人工复核）
        正文指纹与自己的完全相同                      → same_as_own（多半是「只返回自己」的实现，不构成）
        命中拒绝标记 / 401/403                        → denied
    """
    headers = dict((session or {}).get("headers") or {})
    res: Dict[str, Any] = {
        "url_tpl": url_tpl, "param": param, "own": str(own_value),
        "candidates": [], "verdict": "inconclusive", "confirmed": [],
    }

    def shoot(v: str) -> Dict[str, Any]:
        r = pr({"url": url_tpl.replace("{v}", str(v)), "method": "GET", "headers": headers})
        return {"v": str(v), "status": int(r.get("status") or 0),
                "digest": _digest(str(r.get("body") or "")),
                "body": str(r.get("body") or ""),
                "error": r.get("error") or ""}

    base = shoot(str(own_value))
    if base["status"] == 0:
        res["reason"] = "自己的基线请求就没通：%s" % base["error"]
        return res
    res["baseline"] = {"status": base["status"], "digest": base["digest"]}

    for cand in candidates:
        if str(cand) == str(own_value):
            continue
        got = shoot(cand)
        row = {"value": str(cand), "status": got["status"], "digest": got["digest"]}
        if got["status"] == 0:
            row["verdict"] = "error"
            row["reason"] = got["error"] or "无响应"
        elif got["status"] in (401, 403):
            row["verdict"] = "denied"
            row["reason"] = "状态 %d" % got["status"]
        elif _has_any(got["body"], DENY_MARKERS):
            row["verdict"] = "denied"
            row["reason"] = "命中拒绝文案"
        elif got["digest"] == base["digest"]:
            row["verdict"] = "same_as_own"
            row["reason"] = "正文与自己完全相同，不构成越权"
        elif got["status"] == base["status"]:
            hit_marker = ""
            if marker_re:
                mm = re.search(marker_re, got["body"])
                if mm:
                    hit_marker = mm.group(0)
            row["verdict"] = "exposed"
            row["reason"] = ("返回了与自身不同的数据（指纹 %s），需人工复核%s"
                             % (got["digest"], ("；命中标记 " + hit_marker) if hit_marker else ""))
            row["level"] = "L2"
            row["snippet"] = got["body"][:160].replace("\n", " ")
            res["confirmed"].append(row)
        else:
            row["verdict"] = "differs"
            row["reason"] = "状态不同（%d vs %d），需人工判断" % (got["status"], base["status"])
        res["candidates"].append(row)

    if res["confirmed"]:
        res["verdict"] = "exposed"
    elif any(c["verdict"] == "same_as_own" for c in res["candidates"]):
        res["verdict"] = "not_vulnerable"
        res["reason"] = "邻近 id 返回的与自己相同，实现上做了归属判断"
    elif any(c["verdict"] == "denied" for c in res["candidates"]):
        res["verdict"] = "not_vulnerable"
        res["reason"] = "邻近 id 被拒"
    else:
        res["verdict"] = "inconclusive"
        res["reason"] = "全部候选都拿不到可比响应"
    return res


# ───────────────────────── 3. 业务逻辑 ─────────────────────────


LOGIC_VARIANTS = [
    ("负数", "-1"),
    ("零", "0"),
    ("超大", "999999999"),
    ("小数", "0.01"),
    ("非数字", "abc"),
]


def logic(pr: Callable[[Dict[str, Any]], Dict[str, Any]], url: str, method: str = "POST",
          body_tpl: str = "", param: str = "amount",
          session: Optional[Dict[str, Any]] = None,
          variants: Optional[List[Any]] = None,
          normal_value: str = "1") -> Dict[str, Any]:
    """同样的接口喂异常取值，看服务端是否真的校验。

    判据：正常值能过（2xx 且无校验文案）而异常值也过 → accepted（可疑，L2 需人工看业务后果）。
    正常值本身就过不了 → 整条判不了（说明这条链路的正常路径还没打通，别硬下结论）。
    """
    headers = dict((session or {}).get("headers") or {})
    body_tpl = body_tpl or (param + "={v}")
    if method.upper() == "POST" and "content-type" not in {k.lower() for k in headers}:
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    def shoot(v: str) -> Dict[str, Any]:
        r = pr({"url": url, "method": method.upper(),
                "body": body_tpl.replace("{v}", v), "headers": headers})
        return {"v": v, "status": int(r.get("status") or 0), "body": str(r.get("body") or ""),
                "error": r.get("error") or ""}

    res: Dict[str, Any] = {"url": url, "param": param, "verdict": "inconclusive",
                           "accepted": [], "rejected": []}
    base = shoot(normal_value)
    if base["status"] == 0:
        res["reason"] = "正常值请求没通：%s" % base["error"]
        return res
    base_ok = 200 <= base["status"] < 300 and not _has_any(base["body"], REJECT_MARKERS)
    res["baseline"] = {"value": normal_value, "status": base["status"], "ok": base_ok}
    if not base_ok:
        res["reason"] = ("正常值 %s 就没过（状态 %d），这条链路判不了——先确认参数名与正常取值"
                         % (normal_value, base["status"]))
        return res

    for name, val in (variants or LOGIC_VARIANTS):
        got = shoot(val)
        ok2xx = 200 <= got["status"] < 300
        rej = _has_any(got["body"], REJECT_MARKERS)
        row = {"case": name, "value": val, "status": got["status"]}
        if got["status"] == 0:
            row["verdict"] = "error"
            row["reason"] = got["error"]
        elif rej:
            row["verdict"] = "rejected"
            row["reason"] = "命中校验文案：%s" % rej
            res["rejected"].append(row)
        elif ok2xx:
            row["verdict"] = "accepted"
            row["reason"] = "服务端接受，未命中任何校验文案（L2，需看业务后果）"
            row["level"] = "L2"
            res["accepted"].append(row)
        else:
            row["verdict"] = "rejected"
            row["reason"] = "状态 %d" % got["status"]
            res["rejected"].append(row)

    if res["accepted"]:
        res["verdict"] = "accepted"
    else:
        res["verdict"] = "validated"
        res["reason"] = "所有异常取值都被拒了"
    return res


# ───────────────────────── 4. 只读攻击路径图（campaign graph 阶段） ─────────────────────────


def evidence_id(sha256_hex: str) -> str:
    """manifest 里的 sha256 → 稳定的 evidence_id（只读、不落盘）。"""
    digest = str(sha256_hex or "").strip().lower()
    if len(digest) < 16 or any(c not in "0123456789abcdef" for c in digest[:16]):
        return ""
    return "ev-" + digest[:16]


def build_attack_paths(findings: List[Dict[str, Any]], runs: List[Dict[str, Any]],
                       *, limit: int = 500) -> Dict[str, Any]:
    """把 campaign 的 findings/runs 序列化成 confirmed/inferred/dead-end 三份。

    只读：不查网络、不读文件、不猜结论。铁律：
      * confirmed_paths 的每一条边必须有非空 evidence_id，feasibility 必须 1.0；
        已验证但缺证据的只能进 inferred_paths（reason=missing_evidence_id）。
      * refuted 的 finding、blocked/error/interrupted 的 run 进 dead_ends。
      * uncertain 的 finding 进 inferred_paths。
    """
    confirmed: List[Dict[str, Any]] = []
    inferred: List[Dict[str, Any]] = []
    dead: List[Dict[str, Any]] = []

    def tags(f: Dict[str, Any]) -> List[str]:
        out = []
        for eid in f.get("evidence_ids") or []:
            if isinstance(eid, str) and eid.strip():
                out.append(eid.strip())
        return out

    for f in findings or []:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("finding_id") or "")
        state = str(f.get("state") or "uncertain")
        ids = tags(f)
        base = {
            "kind": "finding",
            "finding_id": fid,
            "title": f.get("title") or "",
            "asset": f.get("asset") or "",
            "target": f.get("target") or "",
            "state": state,
            "reason": str(f.get("reason") or ""),
        }
        if state == "verified" and ids:
            confirmed.append({
                "path_id": f"cp-{len(confirmed) + 1:04d}",
                **base,
                "edges": [{
                    "from": f"target:{base['target'] or base['asset']}",
                    "to": f"finding:{fid}",
                    "feasibility": 1.0,
                    "evidence_id": ids[0],
                    "evidence_ids": ids,
                }],
            })
        elif state == "verified":
            inferred.append({
                "path_id": f"ip-{len(inferred) + 1:04d}",
                **base,
                "reason": "missing_evidence_id",
                "edges": [{
                    "from": f"target:{base['target'] or base['asset']}",
                    "to": f"finding:{fid}",
                    "feasibility": 0.5,
                    "evidence_id": "",
                    "evidence_ids": [],
                }],
            })
        elif state == "uncertain":
            inferred.append({
                "path_id": f"ip-{len(inferred) + 1:04d}",
                **base,
                "reason": base["reason"] or "uncertain",
                "edges": [{
                    "from": f"target:{base['target'] or base['asset']}",
                    "to": f"finding:{fid}",
                    "feasibility": 0.5,
                    "evidence_id": "",
                    "evidence_ids": [],
                }],
            })
        else:   # refuted / blocked / error / interrupted 等
            dead.append({
                "path_id": f"de-{len(dead) + 1:04d}",
                **base,
            })

    for r in runs or []:
        if not isinstance(r, dict):
            continue
        state = str(r.get("state") or "")
        if state in ("blocked", "error", "interrupted", "refuted"):
            dead.append({
                "path_id": f"de-{len(dead) + 1:04d}",
                "kind": "run",
                "run_id": r.get("run_id") or "",
                "target": r.get("target") or "",
                "state": state,
                "reason": str(r.get("reason") or ""),
            })

    truncated = False
    total = len(confirmed) + len(inferred) + len(dead)
    if total > limit:
        truncated = True
        overflow = total - limit
        for bucket in (dead, inferred, confirmed):
            if overflow <= 0:
                break
            drop = min(len(bucket), overflow)
            if drop:
                del bucket[-drop:]
                overflow -= drop

    return {
        "schema": "kara.attack-paths/v1",
        "confirmed_paths": confirmed,
        "inferred_paths": inferred,
        "dead_ends": dead,
        "truncated": truncated,
        "limit": limit,
    }
