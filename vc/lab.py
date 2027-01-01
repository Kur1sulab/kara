"""本地红队靶场 adapter：把可复现的 loopback lab plan 接入 Kara campaign。

边界：
* 只接受 data_nature=synthetic_lab、schema=kara.lab-plan/v1 的本地计划；
* 目标必须是 loopback（127.0.0.0/8、::1 或 localhost），禁止公网/内网误触；
* 每一步走 Kara 现有 EngineProber/replay，结果只写 campaign evidence；
* 不执行 shell、脚本、远程命令，不实现 C2/persistence；
* 计划中的命令/脚本字段一律拒收，避免把文本变成执行器。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

from .campaign import Campaign, CampaignError, _atomic_write, _dumps
from . import oob as oobmod
from .probe import EngineProber

SCHEMA_LAB_PLAN = "kara.lab-plan/v1"
PLAN_DATA_NATURE = "synthetic_lab"
PLAN_SOURCE = "kara-lab-adapter"
PLAN_ID_RE = re.compile(r"^lab-[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$")
FORBIDDEN_KEYS = frozenset({
    "command", "cmd", "script", "shell", "powershell", "bash", "exec", "execute",
    "c2", "beacon", "persistence", "payload", "download",
})
ALLOWED_STEP_KINDS = frozenset({"request", "login", "idor", "logic", "cve", "ssrf"})
SECRET_KEYS = frozenset({"password", "secret", "token", "authorization", "cookie", "set-cookie"})


def _canonical_without_hash(doc: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in doc.items() if k != "plan_sha256"}
    return (json.dumps(body, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _is_loopback_target(target: str) -> bool:
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.lower().rstrip(".")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _walk_forbidden(value: Any, path: str = "$") -> Optional[str]:
    if isinstance(value, dict):
        for key, child in value.items():
            name = str(key).strip().lower()
            if name in FORBIDDEN_KEYS:
                return f"禁止字段：{path}.{key}"
            hit = _walk_forbidden(child, f"{path}.{key}")
            if hit:
                return hit
    elif isinstance(value, list):
        for i, child in enumerate(value):
            hit = _walk_forbidden(child, f"{path}[{i}]")
            if hit:
                return hit
    return None


def load_lab_plan(path: str) -> Dict[str, Any]:
    """加载并验证 lab plan；不跟随符号链接/硬链接。"""
    p = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(p) or not os.path.isfile(p):
        raise CampaignError(f"lab plan 不是普通文件：{path}")
    st = os.lstat(p)
    if st.st_nlink > 1:
        raise CampaignError("lab plan 拒绝硬链接别名")
    with open(p, "rb") as fh:
        raw = fh.read()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CampaignError(f"lab plan JSON 损坏：{exc}")
    if not isinstance(doc, dict):
        raise CampaignError("lab plan 顶层必须是对象")
    if doc.get("schema") != SCHEMA_LAB_PLAN:
        raise CampaignError(f"lab plan schema 不符：{doc.get('schema')!r}")
    if doc.get("data_nature") != PLAN_DATA_NATURE:
        raise CampaignError("lab plan data_nature 必须是 synthetic_lab")
    if doc.get("source") != PLAN_SOURCE:
        raise CampaignError("lab plan source 不符")
    plan_id = doc.get("plan_id")
    if not isinstance(plan_id, str) or not PLAN_ID_RE.fullmatch(plan_id):
        raise CampaignError("lab plan plan_id 非法")
    supplied = doc.get("plan_sha256")
    if not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied):
        raise CampaignError("lab plan 缺少合法 plan_sha256")
    actual = hashlib.sha256(_canonical_without_hash(doc)).hexdigest()
    if supplied != actual:
        raise CampaignError("lab plan plan_sha256 不匹配")
    hit = _walk_forbidden(doc)
    if hit:
        raise CampaignError(hit)
    targets = doc.get("targets")
    if not isinstance(targets, list) or not targets:
        raise CampaignError("lab plan targets 必须是非空数组")
    for target in targets:
        if not isinstance(target, str) or not _is_loopback_target(target):
            raise CampaignError(f"lab plan 目标必须是 loopback HTTP(S)：{target!r}")
    steps = doc.get("steps")
    if not isinstance(steps, list) or not steps:
        raise CampaignError("lab plan steps 必须是非空数组")
    for idx, step in enumerate(steps, 1):
        if not isinstance(step, dict):
            raise CampaignError(f"lab plan 第 {idx} 步必须是对象")
        if step.get("kind") not in ALLOWED_STEP_KINDS:
            raise CampaignError(f"lab plan 第 {idx} 步 kind 非法")
        if not isinstance(step.get("name"), str) or not step["name"].strip():
            raise CampaignError(f"lab plan 第 {idx} 步缺 name")
        if step["kind"] == "request":
            if not isinstance(step.get("url"), str) or not _is_loopback_target(step["url"]):
                raise CampaignError(f"lab plan 第 {idx} 步 request url 必须是 loopback")
            if str(step.get("method") or "GET").upper() not in ("GET", "HEAD", "OPTIONS"):
                raise CampaignError("lab plan request 只允许 GET/HEAD/OPTIONS")
            headers = step.get("headers")
            if headers is not None and (
                    not isinstance(headers, dict)
                    or any(not isinstance(k, str) or not isinstance(v, str)
                           for k, v in headers.items())):
                raise CampaignError(f"lab plan 第 {idx} 步 request headers 必须是字符串映射")
        elif step["kind"] == "login":
            if not isinstance(step.get("url"), str) or not _is_loopback_target(step["url"]):
                raise CampaignError(f"lab plan 第 {idx} 步 login url 必须是 loopback")
            if str(step.get("mode") or "form") not in ("form", "json", "basic"):
                raise CampaignError(f"lab plan 第 {idx} 步 login mode 非法")
            for key in ("user", "password"):
                if not isinstance(step.get(key), str) or not step[key]:
                    raise CampaignError(f"lab plan login 缺 {key}")
        elif step["kind"] == "idor":
            if (not isinstance(step.get("url"), str) or "{v}" not in step["url"]
                    or not _is_loopback_target(step["url"].replace("{v}", "1"))):
                raise CampaignError(f"lab plan 第 {idx} 步 idor url 必须是 loopback")
            own = step.get("own")
            if (isinstance(own, bool) or not isinstance(own, (str, int))
                    or not str(own).strip()):
                raise CampaignError(f"lab plan 第 {idx} 步 idor 缺 own")
            ids = step.get("ids")
            if (not isinstance(ids, list) or not ids
                    or any(isinstance(x, bool) or not isinstance(x, (str, int))
                           or not str(x).strip() for x in ids)):
                raise CampaignError("lab plan idor 缺 own/ids")
            if not isinstance(step.get("param", "id"), str) or not str(step.get("param", "id")).strip():
                raise CampaignError(f"lab plan 第 {idx} 步 idor param 非法")
        elif step["kind"] == "logic":
            if not isinstance(step.get("url"), str) or not _is_loopback_target(step["url"]):
                raise CampaignError(f"lab plan 第 {idx} 步 logic url 必须是 loopback")
            if str(step.get("method") or "POST").upper() not in ("POST", "PATCH"):
                raise CampaignError("lab plan logic 只允许 POST/PATCH")
            body = step.get("body", "amount={v}")
            if not isinstance(body, str) or "{v}" not in body:
                raise CampaignError(f"lab plan 第 {idx} 步 logic body 必须含 {{v}}")
            param = step.get("param", "amount")
            if not isinstance(param, str) or not param.strip():
                raise CampaignError(f"lab plan 第 {idx} 步 logic param 非法")
        elif step["kind"] == "cve":
            if not isinstance(step.get("url"), str) or not _is_loopback_target(step["url"]):
                raise CampaignError(f"lab plan 第 {idx} 步 cve url 必须是 loopback")
            rules = step.get("rules")
            if rules is not None and not (
                    isinstance(rules, str)
                    or (isinstance(rules, list) and all(isinstance(r, dict) for r in rules))):
                raise CampaignError(f"lab plan 第 {idx} 步 cve rules 类型非法")
            for key in ("product", "version"):
                if key in step and not isinstance(step[key], str):
                    raise CampaignError(f"lab plan 第 {idx} 步 cve {key} 必须是字符串")
        elif step["kind"] == "ssrf":
            if not isinstance(step.get("url"), str) or not _is_loopback_target(step["url"]):
                raise CampaignError(f"lab plan 第 {idx} 步 ssrf url 必须是 loopback")
            callback = step.get("callback")
            if callback != "auto" and (not isinstance(callback, str)
                                        or not _is_loopback_target(callback)):
                raise CampaignError("lab plan ssrf callback 必须是 loopback HTTP(S)")
            if not isinstance(step.get("param"), str) or not step["param"].strip():
                raise CampaignError("lab plan ssrf 缺 param")
            if "callback_path" in step and not isinstance(step.get("callback_path"), str):
                raise CampaignError("lab plan ssrf callback_path 必须是字符串")
    return {"path": p, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "raw": raw, "doc": doc}


def _endpoint_key(target: str) -> str:
    raw = str(target or "").strip()
    parsed = urlparse(raw if "://" in raw else "http://" + raw)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return f"{host}:{port}"


def validate_plan_targets(plan: Dict[str, Any], campaign_targets: List[str]) -> None:
    allowed = {_endpoint_key(t) for t in campaign_targets}
    allowed.discard("")
    for target in plan["doc"].get("targets") or []:
        if _endpoint_key(target) not in allowed:
            raise CampaignError(f"lab plan 目标不在 campaign scope：{target}")
    for idx, step in enumerate(plan["doc"].get("steps") or [], 1):
        url = step.get("url")
        if not isinstance(url, str):
            continue
        endpoint = _endpoint_key(url.replace("{v}", "1"))
        if endpoint not in allowed:
            raise CampaignError(f"lab plan 第 {idx} 步 URL 不在 campaign scope：{url}")


def _step_finding(step: Dict[str, Any], result: Dict[str, Any], index: int) -> Dict[str, Any]:
    verdict = str(result.get("verdict") or "inconclusive")
    state = {"exposed": "verified", "accepted": "verified", "confirmed": "verified",
             "not_vulnerable": "refuted", "denied": "refuted", "validated": "refuted"}.get(verdict, "uncertain")
    plan_id = str(result.get("plan_id") or "unknown")
    evidence_id = str(result.get("plan_evidence_id") or "")
    severity = str(step.get("severity") or result.get("severity") or "").strip().lower()
    if not severity and isinstance(result.get("results"), list):
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        candidates = [str(item.get("severity") or "").strip().lower()
                      for item in result["results"] if isinstance(item, dict)]
        candidates = [item for item in candidates if item in order]
        if candidates:
            severity = max(candidates, key=lambda item: order[item])
    if severity not in {"critical", "high", "medium", "low", "info"}:
        severity = "info" if verdict in {"observed", "success", "denied", "not_vulnerable"} else "medium"
    return {
        "finding_id": f"lab-{plan_id}-{index:04d}", "db_id": 0,
        "target": str(step.get("url") or ""), "asset": str(step.get("url") or ""),
        "endpoint": str(step.get("url") or ""), "title": str(step.get("name") or ""),
        "sev": severity, "param": str(step.get("param") or ""),
        "sources": "kara-lab-adapter", "evidence": json.dumps(result, ensure_ascii=False, sort_keys=True),
        "repro": "lab-only adapter result; no remote command execution", "files": "",
        "state": state, "reason": f"lab_{verdict}",
        "evidence_ids": [evidence_id] if evidence_id else [],
        "data_nature": PLAN_DATA_NATURE, "lab_plan": True,
    }


def _redact_secrets(value: Any) -> Any:
    """实验室结果也不把会话 cookie/口令写进案件报告。"""
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for key, child in value.items():
            name = str(key).strip().lower().replace("_", "-")
            if name in SECRET_KEYS or name.endswith("-token"):
                out[key] = "<redacted>"
            elif name == "headers" and isinstance(child, dict):
                out[key] = _redact_secrets(child)
            else:
                out[key] = _redact_secrets(child)
        return out
    if isinstance(value, list):
        return [_redact_secrets(item) for item in value]
    return value


def _redacted_plan_bytes(doc: Dict[str, Any]) -> bytes:
    return _dumps(_redact_secrets(doc))


def add_lab_evidence(campaign: Campaign, rel: str, *, source: str,
                     data_nature: str = PLAN_DATA_NATURE) -> Dict[str, Any]:
    """登记 lab 证据；同路径同内容重试沿用原 observed_at，保证 resume 幂等。"""
    path = os.path.join(campaign.root, *rel.split("/"))
    with open(path, "rb") as fh:
        raw = fh.read()
    size = len(raw)
    digest = hashlib.sha256(raw).hexdigest()
    observed_at = ""
    try:
        items = campaign.manifest._load().get("items") or []
    except Exception:  # noqa: BLE001
        items = []
    for item in items:
        if (isinstance(item, dict) and item.get("path") == rel
                and item.get("sha256") == digest and item.get("size") == size
                and item.get("source") == source
                and item.get("data_nature") == data_nature):
            observed_at = str(item.get("observed_at") or "")
            break
    if not observed_at:
        observed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return campaign.manifest.add(rel, source=source, observed_at=observed_at,
                                 data_nature=data_nature)


def canonicalize_evidence(results: Dict[str, Any], plan_sha256: str) -> str:
    """把 finding 的 evidence_ids 对齐到 manifest 条目的稳定 evidence_id。"""
    from . import chain
    eid = chain.evidence_id(plan_sha256)
    if not eid:
        return ""
    for finding in results.get("findings") or []:
        if isinstance(finding, dict):
            finding["evidence_ids"] = [eid]
    return eid


def _normalize_cve_verdict(result: Dict[str, Any]) -> Dict[str, Any]:
    """把 cveverify 的 summary 聚合成 campaign finding 可消费的顶层 verdict。"""
    summary = result.get("summary")
    if not isinstance(summary, dict):
        result["verdict"] = "unverifiable"
        return result
    if int(summary.get("confirmed") or 0) > 0:
        result["verdict"] = "confirmed"
    elif int(summary.get("blocked") or 0) > 0:
        result["verdict"] = "blocked"
    elif int(summary.get("inconclusive") or 0) > 0:
        result["verdict"] = "inconclusive"
    elif int(summary.get("unverifiable") or 0) > 0:
        result["verdict"] = "unverifiable"
    elif int(summary.get("not_vulnerable") or 0) > 0:
        result["verdict"] = "not_vulnerable"
    else:
        result["verdict"] = "unverifiable"
    return result


def run_lab_plan(plan: Dict[str, Any], *, campaign: Campaign, engine: str,
                 timeout: int = 10, deadline: Optional[float] = None,
                 progress: Any = None) -> Dict[str, Any]:
    """执行计划中的有限本地验证步骤，返回 synthetic findings/events/summary。"""
    doc = plan["doc"]

    def _notify(event: str, **payload: Any) -> None:
        if callable(progress):
            try:
                progress({"event": event, **payload})
            except Exception:  # noqa: BLE001
                pass

    prober = EngineProber(engine, timeout=timeout, follow_redirects=False)
    session: Optional[Dict[str, Any]] = None
    oob_server: Optional[Any] = None
    oob_hits_path = os.path.join(campaign.root, "evidence", "oob-hits.jsonl")
    findings: List[Dict[str, Any]] = []
    events: List[Dict[str, Any]] = []
    try:
        available = getattr(prober, "available", None)
        if callable(available) and not available():
            raise CampaignError("lab plan 需要支持 replay 子命令的本地 sweep 引擎")
        for idx, step in enumerate(doc["steps"], 1):
            if deadline is not None and time.time() >= deadline:
                raise CampaignError("lab plan 超出案件预算")
            kind = step["kind"]
            _notify("lab_step_start", kind=kind,
                    name=str(step.get("name") or kind), index=idx)
            if kind == "request":
                response = prober({"url": step["url"], "method": step.get("method", "GET"),
                                   "headers": step.get("headers") or {}})
                result = {"verdict": "observed" if int(response.get("status") or 0) else "inconclusive",
                          "status": response.get("status", 0), "body_digest": hashlib.sha256(
                              str(response.get("body") or "").encode()).hexdigest()[:16],
                          "error": response.get("error", "")}
            elif kind == "login":
                from . import chain
                result = chain.login(prober, step["url"], step["user"], step["password"],
                                     mode=step.get("mode", "form"))
                if result.get("verdict") == "success":
                    session = result.get("session")
            elif kind == "idor":
                from . import chain
                result = chain.idor(prober, step["url"], step.get("param", "id"),
                                    step["own"], [str(x) for x in step["ids"]], session=session)
            elif kind == "logic":
                from . import chain
                result = chain.logic(prober, step["url"], method=step.get("method", "POST"),
                                     body_tpl=step.get("body", "amount={v}"),
                                     param=step.get("param", "amount"), session=session,
                                     normal_value=step.get("normal", "1"))
            elif kind == "ssrf":
                # 仅在 loopback 靶站中验证本地 HTTP 回连；OOB recorder 本身由
                # 本次案件临时持有，计划不接受公网 callback；服务随本步骤收尾。
                if oob_server is None:
                    oob_server = oobmod.OobServer(
                        http_host="127.0.0.1", http_port=0,
                        dns_host="127.0.0.1", dns_port=0,
                        hits_path=oob_hits_path, enable_dns=False)
                    oob_server.start()
                callback = step["callback"]
                if callback == "auto":
                    callback = oob_server.url("127.0.0.1", step.get("callback_path", "/cb"))
                sep = "&" if "?" in step["url"] else "?"
                probe_url = f"{step['url']}{sep}{step['param']}={quote(callback, safe='')}"
                response = prober({"url": probe_url, "method": "GET",
                                   "headers": (session or {}).get("headers") or {}})
                deadline = time.time() + 2.0
                hits = []
                while time.time() < deadline:
                    hits = oob_server.hits(token_only=True)
                    if hits:
                        break
                    time.sleep(0.02)
                result = {"verdict": "confirmed" if hits else (
                              "callback_requested" if int(response.get("status") or 0)
                              else "inconclusive"),
                          "status": response.get("status", 0), "callback": callback,
                          "oob_hits": len(hits),
                          "body_digest": hashlib.sha256(
                              str(response.get("body") or "").encode()).hexdigest()[:16],
                          "error": response.get("error", "")}
            else:
                from . import cveverify
                rules = step.get("rules")
                if isinstance(rules, list):
                    result = cveverify.run(prober, step["url"],
                                           product=step.get("product", ""),
                                           version=step.get("version", ""),
                                           rules=rules)
                else:
                    result = cveverify.run(prober, step["url"],
                                           product=step.get("product", ""),
                                           version=step.get("version", ""),
                                           rule_path=rules or "")
                result = _normalize_cve_verdict(dict(result or {}))
            result = _redact_secrets(dict(result or {}))
            result["plan_id"] = doc["plan_id"]
            result["plan_sha256"] = doc["plan_sha256"]
            result["step_index"] = idx
            result["plan_evidence_id"] = f"ev-lab-{doc['plan_id']}-{idx:04d}"
            finding = _step_finding(step, result, idx)
            findings.append(finding)
            events.append({"step": idx, "name": step["name"], "kind": kind,
                           "verdict": result.get("verdict", ""), "state": finding["state"],
                           "data_nature": PLAN_DATA_NATURE})
            _notify("lab_step_end", kind=kind,
                    name=str(step.get("name") or kind), index=idx,
                    status=finding["state"])
    finally:
        prober.close()
        if oob_server is not None:
            oob_server.stop()
    out = {"schema": "kara.lab-results/v1", "data_nature": PLAN_DATA_NATURE,
            "source": PLAN_SOURCE, "plan_id": doc["plan_id"],
            "plan_sha256": doc["plan_sha256"], "findings": findings,
            "events": events, "stats": {"steps": len(doc["steps"]),
                                         "findings": len(findings),
                                         "calls": prober.calls, "failures": prober.failures}}
    if os.path.isfile(oob_hits_path):
        out["oob_hits_path"] = "evidence/oob-hits.jsonl"
    return out


def write_lab_results(campaign: Campaign, results: Dict[str, Any]) -> str:
    oob_rel = str(results.get("oob_hits_path") or "")
    if oob_rel:
        oob_path = os.path.join(campaign.root, *oob_rel.split("/"))
        if os.path.isfile(oob_path):
            add_lab_evidence(campaign, oob_rel, source="kara-lab-adapter:oob")
    path = os.path.join(campaign.root, "evidence", "lab-results.json")
    _atomic_write(path, _dumps(results))
    add_lab_evidence(campaign, "evidence/lab-results.json", source="kara-lab-adapter")
    return path


__all__ = ["SCHEMA_LAB_PLAN", "load_lab_plan", "run_lab_plan", "write_lab_results",
           "add_lab_evidence", "canonicalize_evidence"]
