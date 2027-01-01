"""策略层：事实 → 有依据的下一步行动队列（纯标准库、确定性、可审计）。

定位
    * 不做网络请求、不执行命令，只做推理与排序。
    * 每条行动必须指向至少一个 finding_id，并带 why（证据/原因）、评分、
      预期证据和停止条件；没有事实依据的行动一律不生成。
    * 依据可来自默认 campaign 的 findings/attack-paths/auth_context，也可
      从案件目录离线重放（`kara strategy <dir>`）。

判定口径
    1. verified 的 finding 只向纵深推进（后渗透/链式扩展），不重复确认。
    2. uncertain 的 finding 先做确认型动作；blocked/error/interrupted 只给
       低成本替代路径；refuted 不生成行动。
    3. 需要登录态的动作：只有 auth_context 显示该目标已被 cookie-map 覆盖
       才放行，否则标 blocked（missing_auth_context），不假装可执行。
    4. 预算耗尽时顶层 decision=blocked，停止原因 budget_exhausted。
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

SCHEMA_STRATEGY = "kara.strategy/v1"
PLAYBOOK_VERSION = "2026-12-25.1"

SEV_WEIGHT = {"critical": 50.0, "high": 40.0, "medium": 30.0,
              "low": 15.0, "info": 5.0}
STATE_FACTOR = {"verified": 1.0, "uncertain": 0.85, "blocked": 0.35,
                "error": 0.40, "interrupted": 0.50, "refuted": 0.0}

# category -> (confirmed/verified 后的纵深动作, 未确认时的确认动作)
# action spec: (kind, title, weight, requires_auth, mode, expected_evidence)
CONFIRM_ACTIONS: Dict[str, List[tuple]] = {
    "initial_access": [
        ("replay_initial_access", "复核初始访问通道是否可重复进入", 32, False,
         "lab_exec", "重放原始请求并记录成功/失败响应指纹"),
    ],
    "privilege_escalation": [
        ("confirm_privilege_level", "复核提权后的有效身份与权限边界", 34, False,
         "lab_exec", "id/uid/euid 与受限文件访问结果"),
    ],
    "lateral_movement": [
        ("confirm_lateral_reach", "复核横向可达节点与凭据来源", 33, False,
         "lab_exec", "目标节点身份与内部资源响应"),
    ],
    "persistence": [
        ("confirm_persistence_entry", "复核持久化入口与重启后的存活", 30, False,
         "lab_exec", "计划任务/服务配置与重启后注册记录"),
    ],
    "collection": [
        ("confirm_collection_scope", "复核已采集证据的权限与业务边界", 28, False,
         "read_only", "采集文件清单、权限与来源记录"),
    ],
    "upload": [
        ("confirm_upload_execution", "复核上传文件是否可被解析执行", 36, False,
         "read_only", "上传响应、回访状态与执行结果"),
    ],
    "sqli": [
        ("confirm_sqli_boolean", "复核 SQL 注入布尔/时间差异", 36, False,
         "read_only", "真/假 payload 响应差异与误差范围"),
    ],
    "ssrf": [
        ("confirm_ssrf_oob", "复核 SSRF 回连或内网可达性", 35, False,
         "read_only", "OOB 回连记录或内网响应差异"),
    ],
    "rce": [
        ("confirm_command_injection", "复核命令注入的可重复执行", 37, False,
         "read_only", "无害命令回显与对照请求"),
    ],
    "deserialization": [
        ("confirm_deserialization_effect", "复核反序列化触发的可观测副作用", 35, False,
         "read_only", "受控对象副作用与对照响应"),
    ],
    "cve": [
        ("confirm_cve_repro", "用最小 PoC 复核 CVE 可利用性", 34, False,
         "read_only", "版本证据、PoC 请求与响应差异"),
    ],
    "access_control": [
        ("confirm_authz_diff", "用同一账号对照复核越权/未授权差异", 35, True,
         "read_only", "双身份对照响应与业务数据字段"),
    ],
    "auth": [
        ("confirm_auth_state", "复核登录态与会话边界", 30, True,
         "read_only", "登录前后响应与受保护接口状态"),
    ],
    "exposure": [
        ("confirm_sensitive_exposure", "复核泄露字段的真实敏感度与最小范围", 28, False,
         "read_only", "字段样例、权限要求与脱敏影响说明"),
    ],
    "generic": [
        ("triage_finding", "人工复核该发现的证据与可利用性", 18, False,
         "manual", "人工判定记录与补证材料"),
    ],
}

DEEPEN_ACTIONS: Dict[str, List[tuple]] = {
    "initial_access": [
        ("post_access_enum", "初始访问后做最小化环境画像", 40, False,
         "lab_exec", "主机身份/权限/网络位置与可读配置"),
        ("privilege_escalation_probe", "基于当前会话查找提权路径", 36, False,
         "lab_exec", "提权前后 uid/euid 与变更产物"),
        ("lateral_discovery", "发现同网段可横向节点与信任关系", 30, False,
         "lab_exec", "邻接主机、管理端点与会话记录"),
    ],
    "privilege_escalation": [
        ("lateral_discovery", "用已获权限查找横向移动路径", 40, False,
         "lab_exec", "可达内网服务与凭据来源"),
        ("collect_tiered_evidence", "按最小必要采集高价值证据", 30, False,
         "lab_exec", "证据清单、权限与来源"),
    ],
    "lateral_movement": [
        ("collect_tiered_evidence", "在横向节点采集分层证据", 38, False,
         "lab_exec", "节点身份与关键配置证据"),
        ("verify_persistence_and_rollback", "验证持久化与回滚闭环", 24, False,
         "lab_exec", "重启后存活记录与清理校验"),
    ],
    "upload": [
        ("post_access_enum", "上传执行后做最小化环境画像", 40, False,
         "lab_exec", "webshell/C2 会话的 uid 与目录权限"),
        ("rollback_upload_artifact", "验证上传产物可清理且业务仍可用", 24, False,
         "lab_exec", "上传文件删除校验与基线对比"),
    ],
    "sqli": [
        ("prove_data_boundary", "在最小范围内证明数据读取边界", 38, False,
         "read_only", "单条可控查询结果与权限边界"),
        ("probe_sqli_file_read", "评估 SQL 注入到文件读取的可达性", 26, False,
         "lab_exec", "受控文件读取响应与权限证据"),
    ],
    "ssrf": [
        ("probe_metadata_endpoint", "复核 SSRF 到元数据/内部服务的可达性", 36, False,
         "read_only", "元数据或内网服务响应指纹"),
    ],
    "rce": [
        ("post_access_enum", "RCE 后做最小化环境画像", 40, False,
         "lab_exec", "命令回显、uid 与目录权限"),
        ("privilege_escalation_probe", "基于命令执行查找提权路径", 34, False,
         "lab_exec", "提权前后权限与变更产物"),
    ],
    "deserialization": [
        ("post_access_enum", "反序列化利用后做最小化环境画像", 40, False,
         "lab_exec", "执行回显、uid 与可读配置"),
    ],
    "cve": [
        ("cve_poc_repro", "整理 CVE 最小复现与影响边界", 32, False,
         "read_only", "版本证据与最小 PoC 请求响应"),
    ],
    "access_control": [
        ("prove_authz_impact", "证明越权对业务数据的实际影响", 38, True,
         "read_only", "双身份数据差异与最小样例"),
        ("neighbor_id_boundary", "在相邻 ID 上做同账号差分复核", 28, True,
         "read_only", "相邻 ID 响应差异与拒绝标记"),
    ],
    "auth": [
        ("session_boundary_check", "复核会话固定/失效/权限边界", 32, True,
         "read_only", "会话变更前后状态与受保护接口结果"),
    ],
    "exposure": [
        ("validate_sensitive_fields", "验证泄露字段的实际敏感度与范围", 28, False,
         "read_only", "脱敏样例与字段来源说明"),
    ],
    "generic": [
        ("evidence_consolidation", "整理证据链并确认是否需要升级", 14, False,
         "manual", "证据清单与人工复核结论"),
    ],
}

FALLBACK_ACTIONS: Dict[str, List[tuple]] = {
    "blocked": [
        ("retryWithBackoff", "记录拦截/超时原因并稍后重试", 12, False,
         "manual", "拦截原因、重试时间与响应差异"),
    ],
    "error": [
        ("retryWithBackoff", "排查执行错误后用最小请求重试", 16, False,
         "manual", "错误日志与修正后的响应"),
    ],
    "interrupted": [
        ("resumeInterruptedCheck", "从断点恢复被中断的验证", 18, False,
         "manual", "断点位置与恢复后的结果"),
    ],
}


def _now() -> str:
    return (datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds").replace("+00:00", "Z"))


def _sev_of(f: Dict[str, Any]) -> str:
    sev = str(f.get("sev") or f.get("severity") or "info").lower()
    return sev if sev in SEV_WEIGHT else "info"


def classify_finding(f: Dict[str, Any]) -> str:
    """按标题/证据/来源/原因归类；顺序保证「上传」不会被泛化成 RCE。"""
    text = " ".join(str(f.get(k) or "") for k in
                    ("title", "reason", "evidence", "sources", "source",
                     "endpoint", "param", "cve")).lower()
    if f.get("redteam_lab") or "redteam" in text or "初始访问" in text:
        for cat, markers in (
            ("initial_access", ("初始访问", "initial_access")),
            ("privilege_escalation", ("权限提升", "privilege_escalation", "提权")),
            ("lateral_movement", ("横向移动", "lateral_movement", "横向")),
            ("persistence", ("持久化", "persistence")),
            ("collection", ("采集", "collection")),
        ):
            if any(m in text for m in markers):
                return cat
    if any(m in text for m in ("upload", "上传", "webshell", "文件上传")):
        return "upload"
    if any(m in text for m in ("sql injection", "sqli", "sql注入", "sql 注入")):
        return "sqli"
    if any(m in text for m in ("ssrf", "服务端请求伪造", "回连")):
        return "ssrf"
    if any(m in text for m in ("deserial", "反序列化")):
        return "deserialization"
    if f.get("cve") or "cve-" in text:
        return "cve"
    if any(m in text for m in ("command injection", "rce", "命令注入", "命令执行")):
        return "rce"
    if any(m in text for m in ("未授权", "越权", "idor", "unauth",
                               "访问控制", "access control")):
        return "access_control"
    if any(m in text for m in ("弱口令", "口令", "login", "登录", "认证", "auth")):
        return "auth"
    if any(m in text for m in ("泄露", "敏感", "exposure", "leak")):
        return "exposure"
    return "generic"


def _finding_id(f: Dict[str, Any]) -> str:
    return str(f.get("finding_id") or f.get("id") or
               hashlib.sha256(json.dumps(f, sort_keys=True, ensure_ascii=False,
                                         default=str).encode()).hexdigest()[:12])


def _target_of(f: Dict[str, Any]) -> str:
    return str(f.get("target") or f.get("asset") or f.get("endpoint") or "")


def _target_covered(target: str, auth_context: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(auth_context, dict):
        return False
    if str(auth_context.get("status") or "") == "full":
        return True
    covered = auth_context.get("covered_targets") or []
    return any(str(target) == str(t) for t in covered)


def _make_action(f: Dict[str, Any], cat: str, spec: tuple,
                 action_state: str, auth_context: Optional[Dict[str, Any]],
                 path_evidence: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    kind, title, weight, requires_auth, mode, expected = spec
    fid = _finding_id(f)
    target = _target_of(f)
    state = action_state
    blocked_reason = ""
    if requires_auth and not _target_covered(target, auth_context):
        state = "blocked"
        blocked_reason = "missing_auth_context"
    sev = _sev_of(f)
    sev_w = SEV_WEIGHT[sev]
    state_factor = STATE_FACTOR.get(str(f.get("state") or "uncertain"), 0.5)
    evidence_bonus = 5.0 if f.get("evidence") else 0.0
    path_bonus = 6.0 if path_evidence and fid in path_evidence else 0.0
    score = round(sev_w * state_factor + float(weight) * 0.5 +
                  evidence_bonus + path_bonus, 1)
    aid = "act-" + hashlib.sha256(
        f"{fid}|{kind}|{target}".encode()).hexdigest()[:12]
    raw_why = str(f.get("evidence") or f.get("reason") or f.get("title") or "")
    action = {
        "action_id": aid,
        "kind": kind,
        "title": title,
        "category": cat,
        "target": target,
        "endpoint": str(f.get("endpoint") or ""),
        "finding_ids": [fid],
        "why": raw_why[:240],
        "state": state,
        "mode": mode,
        "requires_auth": bool(requires_auth),
        "score": score,
        "score_factors": {
            "severity": sev,
            "severity_weight": sev_w,
            "finding_state": str(f.get("state") or "uncertain"),
            "state_factor": state_factor,
            "action_weight": float(weight),
            "evidence_bonus": evidence_bonus,
            "path_bonus": path_bonus,
        },
        "expected_evidence": expected,
        "stop_condition": ("该行动被 WAF/权限明确拒绝或连续两次无差异；"
                           "禁止扩大请求范围"),
    }
    if blocked_reason:
        action["blocked_reason"] = blocked_reason
    if path_evidence and fid in path_evidence:
        action["attack_path_id"] = path_evidence[fid]
    return action


def _path_index(paths_doc: Optional[Dict[str, Any]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not isinstance(paths_doc, dict):
        return out
    for item in (paths_doc.get("confirmed_paths") or []):
        if not isinstance(item, dict):
            continue
        pid = str(item.get("path_id") or "")
        if item.get("finding_id"):
            out[str(item["finding_id"])] = pid
        for edge in item.get("edges") or []:
            if isinstance(edge, dict) and edge.get("finding_id"):
                out[str(edge["finding_id"])] = pid
    return out


def build_strategy(*, campaign_id: str = "", profile: str = "default",
                   data_nature: str = "synthetic_lab",
                   targets: Optional[List[str]] = None,
                   findings_doc: Optional[Dict[str, Any]] = None,
                   paths_doc: Optional[Dict[str, Any]] = None,
                   auth_context: Optional[Dict[str, Any]] = None,
                   budget_exhausted: bool = False,
                   max_actions: int = 20) -> Dict[str, Any]:
    """根据案件事实生成策略队列；无网络、无副作用、同输入同输出。"""
    findings_doc = findings_doc or {}
    findings = [f for f in (findings_doc.get("findings") or [])
                if isinstance(f, dict)]
    paths = _path_index(paths_doc)
    # 已由后续 verified finding 证明完成的纵深动作不再重复推荐
    verified_cats = {classify_finding(f) for f in findings
                     if str(f.get("state") or "") == "verified"}
    skip_kinds = set()
    if "privilege_escalation" in verified_cats:
        skip_kinds.add("privilege_escalation_probe")
    if "lateral_movement" in verified_cats:
        skip_kinds.add("lateral_discovery")
    if "collection" in verified_cats:
        skip_kinds.update({"collect_tiered_evidence", "post_access_enum"})
    if "persistence" in verified_cats:
        skip_kinds.add("verify_persistence_and_rollback")
    actions: List[Dict[str, Any]] = []
    for f in findings:
        state = str(f.get("state") or "uncertain")
        if state == "refuted":
            continue
        cat = classify_finding(f)
        if state == "verified":
            specs = DEEPEN_ACTIONS.get(cat) or DEEPEN_ACTIONS["generic"]
            action_state = "proposed"
        elif state == "uncertain":
            specs = CONFIRM_ACTIONS.get(cat) or CONFIRM_ACTIONS["generic"]
            action_state = "proposed"
        else:
            specs = FALLBACK_ACTIONS.get(state) or FALLBACK_ACTIONS["error"]
            action_state = "proposed"
        for spec in specs:
            if state == "verified" and spec[0] in skip_kinds:
                continue
            actions.append(_make_action(f, cat, spec, action_state,
                                        auth_context, paths))
    # 去重：同 finding + kind + target 只保留最高分
    dedup: Dict[tuple, Dict[str, Any]] = {}
    for a in actions:
        key = (tuple(a.get("finding_ids") or []), a.get("kind"), a.get("target"))
        if key not in dedup or a["score"] > dedup[key]["score"]:
            dedup[key] = a
    actions = sorted(dedup.values(),
                     key=lambda a: (-a["score"], a["action_id"]))[:max(1, int(max_actions))]
    proposed = [a for a in actions if a.get("state") == "proposed"]
    blocked = [a for a in actions if a.get("state") == "blocked"]
    stop_reasons: List[str] = []
    if budget_exhausted:
        decision = "blocked"
        stop_reasons.append("budget_exhausted")
    elif not actions:
        decision = "complete"
        stop_reasons.append("no_actions")
    elif not proposed:
        decision = "blocked"
        stop_reasons.append("all_actions_blocked")
    else:
        decision = "continue"
    top = actions[0] if actions else None
    counts: Dict[str, int] = {}
    for f in findings:
        st = str(f.get("state") or "uncertain")
        counts[st] = counts.get(st, 0) + 1
    auth_summary = None
    if isinstance(auth_context, dict):
        auth_summary = {
            "status": auth_context.get("status"),
            "targets_total": auth_context.get("targets_total"),
            "covered_targets": auth_context.get("covered_targets") or [],
            "missing_targets": auth_context.get("missing_targets") or [],
            "expires_at": auth_context.get("expires_at"),
        }
    return {
        "schema": SCHEMA_STRATEGY,
        "playbook_version": PLAYBOOK_VERSION,
        "generated_at": _now(),
        "campaign_id": campaign_id,
        "profile": profile,
        "data_nature": data_nature,
        "targets": list(targets or []),
        "auth_context": auth_summary,
        "summary": {
            "findings_total": len(findings),
            "finding_states": counts,
            "actions_total": len(actions),
            "proposed": len(proposed),
            "blocked": len(blocked),
            "decision": decision,
            "stop_reasons": stop_reasons,
            "top_action": ({
                "action_id": top.get("action_id"),
                "kind": top.get("kind"),
                "title": top.get("title"),
                "score": top.get("score"),
                "state": top.get("state"),
                "target": top.get("target"),
            } if top else None),
        },
        "stop_conditions": [
            "budget_exhausted",
            "no_proposed_actions",
            "all_actions_blocked",
            "scope_or_target_mismatch",
        ],
        "actions": actions,
    }


def _read_json_file(path: str) -> Optional[Dict[str, Any]]:
    try:
        if os.path.islink(path):
            return None
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _load_events(root: str) -> List[Dict[str, Any]]:
    path = os.path.join(root, "events.jsonl")
    out: List[Dict[str, Any]] = []
    try:
        if os.path.islink(path):
            return out
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if isinstance(ev, dict):
                    out.append(ev)
    except OSError:
        pass
    return out


def build_from_campaign_dir(root: str, max_actions: int = 20) -> Dict[str, Any]:
    """离线读取案件目录重算策略（不修改任何文件）。"""
    root = os.path.abspath(os.path.expanduser(root))
    state = _read_json_file(os.path.join(root, "state.json")) or {}
    findings_doc = _read_json_file(os.path.join(root, "findings.json")) or {}
    paths_doc = _read_json_file(os.path.join(root, "attack-paths.json")) or {}
    events = _load_events(root)
    auth_ctx = None
    budget_exhausted = str(state.get("stop_reason") or "") == "budget_exhausted"
    for ev in events:
        kind = ev.get("kind")
        payload = ev.get("payload") or {}
        if kind == "auth_context" and isinstance(payload, dict):
            auth_ctx = payload
        if kind == "budget_exhausted":
            budget_exhausted = True
    return build_strategy(
        campaign_id=str(state.get("campaign_id") or ""),
        profile=str(state.get("profile") or "default"),
        data_nature=str(state.get("data_nature") or "synthetic_lab"),
        targets=[str(t) for t in (state.get("targets") or [])],
        findings_doc=findings_doc,
        paths_doc=paths_doc,
        auth_context=auth_ctx,
        budget_exhausted=budget_exhausted,
        max_actions=max_actions,
    )


__all__ = ["SCHEMA_STRATEGY", "PLAYBOOK_VERSION", "classify_finding",
           "build_strategy", "build_from_campaign_dir"]
