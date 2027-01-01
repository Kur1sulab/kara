"""策略层 → 红队计划草案 → 对齐检查（纯标准库、离线、不可执行草案）。

draft schema: kara.redteam-plan-draft/v1
alignment schema: kara.strategy-plan-alignment/v1

draft 永远带 executable=false，只把策略动作映射成待人工补全的 redteam-lab
阶段步骤（required_inputs + candidate_kinds）。人工补全为合法
kara.redteam-plan/v1 后，经 redteam.seal_plan_checked() 校验并封印才可执行。
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

SCHEMA_DRAFT = "kara.redteam-plan-draft/v1"
SCHEMA_ALIGNMENT = "kara.strategy-plan-alignment/v1"
SCHEMA_LAB_PROFILE = "kara.redteam-lab-profile/v1"
PHASE_ORDER = ["initial_access", "privilege_escalation", "lateral_movement",
               "persistence", "collection"]

ACTION_TO_PHASE = {
    "replay_initial_access": "initial_access",
    "confirm_upload_execution": "initial_access",
    "confirm_command_injection": "initial_access",
    "confirm_privilege_level": "privilege_escalation",
    "privilege_escalation_probe": "privilege_escalation",
    "confirm_lateral_reach": "lateral_movement",
    "lateral_discovery": "lateral_movement",
    "confirm_persistence_entry": "persistence",
    "verify_persistence_and_rollback": "persistence",
    "post_access_enum": "collection",
    "collect_tiered_evidence": "collection",
    "confirm_collection_scope": "collection",
}

PHASE_INPUTS = {
    "initial_access": ["kind", "session_id", "session_role", "url", "method",
                       "inject/file_fields"],
    "privilege_escalation": ["kind", "from_session", "to_session",
                             "suid_bin/sudo_bin or args"],
    "lateral_movement": ["kind", "from_session", "to_session", "secret_path",
                         "url"],
    "persistence": ["kind", "sessions", "restart_timeout_seconds"],
    "collection": ["name", "session", "command"],
}

PHASE_CANDIDATES = {
    "initial_access": ["http-command-injection", "http-file-upload"],
    "privilege_escalation": ["sudo-find", "sudo-argv", "suid-find", "suid-argv"],
    "lateral_movement": ["http-master-token"],
    "persistence": ["cron-beacon"],
    "collection": ["collection[]"],
}

PLAN_ID_RE = re.compile(r"^lab-[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$")


class StrategyPlanError(Exception):
    """策略草案/对齐错误。"""


def _now() -> str:
    return (datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds").replace("+00:00", "Z"))


def _lab_http_target(target: Any) -> bool:
    if not isinstance(target, str):
        return False
    p = urlsplit(target)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        return False
    h = p.hostname.lower().rstrip(".")
    if h in ("localhost", "host.docker.internal", "gateway.docker.internal"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def _target_from_strategy(strategy_doc: Dict[str, Any], explicit: str = "") -> str:
    candidates: List[str] = []
    if explicit:
        candidates.append(str(explicit))
    for t in strategy_doc.get("targets") or []:
        candidates.append(str(t))
    for action in strategy_doc.get("actions") or []:
        if isinstance(action, dict) and action.get("target"):
            candidates.append(str(action["target"]))
    for c in candidates:
        if _lab_http_target(c):
            return c
    raise StrategyPlanError(
        "策略草案只针对隔离 redteam-lab 目标（loopback/private HTTP(S)）")


def _plan_id_for(strategy_doc: Dict[str, Any], explicit: str = "") -> str:
    if explicit:
        if not PLAN_ID_RE.fullmatch(str(explicit)):
            raise StrategyPlanError("plan_id 非法：须匹配 lab-[a-zA-Z0-9._-]{3,64}")
        return str(explicit)
    basis = "|".join([str(strategy_doc.get("campaign_id") or "")] + [
        str(a.get("action_id") or "") for a in (strategy_doc.get("actions") or [])
        if isinstance(a, dict)])
    return "lab-draft-" + hashlib.sha256(basis.encode()).hexdigest()[:10]


def build_draft(strategy_doc: Dict[str, Any], *, target: str = "",
                plan_id: str = "") -> Dict[str, Any]:
    """把策略动作映射成不可执行的 redteam 计划草案。"""
    if not isinstance(strategy_doc, dict) or strategy_doc.get("schema") != "kara.strategy/v1":
        raise StrategyPlanError("strategy_doc 必须是 kara.strategy/v1")
    chosen_target = _target_from_strategy(strategy_doc, target)
    pid = _plan_id_for(strategy_doc, plan_id)
    steps: List[Dict[str, Any]] = []
    seen = set()
    for action in strategy_doc.get("actions") or []:
        if not isinstance(action, dict):
            continue
        if str(action.get("state") or "") != "proposed":
            continue
        kind = str(action.get("kind") or "")
        phase = ACTION_TO_PHASE.get(kind)
        if not phase:
            continue
        key = (phase, str(action.get("action_id") or ""), str(action.get("target") or ""))
        if key in seen:
            continue
        seen.add(key)
        step = {
            "phase": phase,
            "executor_field": phase,
            "strategy_action_id": action.get("action_id"),
            "strategy_kind": kind,
            "title": action.get("title") or "",
            "target": action.get("target") or chosen_target,
            "finding_ids": action.get("finding_ids") or [],
            "why": action.get("why") or "",
            "expected_evidence": action.get("expected_evidence") or "",
            "score": action.get("score"),
            "candidate_kinds": PHASE_CANDIDATES[phase],
            "required_inputs": list(PHASE_INPUTS[phase]),
            "status": "needs_operator_input",
        }
        steps.append(step)
    steps.sort(key=lambda s: (PHASE_ORDER.index(s["phase"]), -(float(s.get("score") or 0))))
    if not steps:
        raise StrategyPlanError("策略队列中没有可映射为 redteam-lab 阶段的动作")
    mapped_ids = {s.get("strategy_action_id") for s in steps}
    unmapped = [a for a in (strategy_doc.get("actions") or [])
                if isinstance(a, dict) and a.get("action_id") not in mapped_ids]
    return {
        "schema": SCHEMA_DRAFT,
        "generated_at": _now(),
        "source": "kara-strategy",
        "strategy_schema": strategy_doc.get("schema"),
        "strategy_playbook_version": strategy_doc.get("playbook_version"),
        "campaign_id": strategy_doc.get("campaign_id") or "",
        "plan_id": pid,
        "profile": "redteam-lab",
        "data_nature": "synthetic_lab",
        "executable": False,
        "targets": [chosen_target],
        "steps": steps,
        "unmapped_actions": len(unmapped),
        "approval": {
            "state": "draft",
            "required": [
                "operator_fills_each_step_required_inputs",
                "operator_reviews_scope_and_side_effects",
                "convert_to_kara.redteam-plan/v1_and_seal",
            ],
            "note": "draft 不可直接执行；补全字段并经 kara redteam-seal 封印后才可交给 redteam-lab",
        },
    }


def load_draft(path: str) -> Dict[str, Any]:
    """读取草案并做安全校验（普通文件、非链接、schema、不可执行）。"""
    p = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(p) or not os.path.isfile(p):
        raise StrategyPlanError(f"计划草案不是普通文件：{path}")
    st = os.lstat(p)
    if st.st_nlink > 1:
        raise StrategyPlanError("计划草案拒绝硬链接别名")
    try:
        with open(p, "rb") as fh:
            raw = fh.read()
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
        raise StrategyPlanError(f"计划草案读取失败：{exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_DRAFT:
        raise StrategyPlanError("计划草案 schema 不符")
    if doc.get("executable") is not False:
        raise StrategyPlanError("计划草案必须 executable=false")
    if not isinstance(doc.get("steps"), list) or not doc["steps"]:
        raise StrategyPlanError("计划草案缺少 steps")
    targets = doc.get("targets")
    if not isinstance(targets, list) or not targets or not all(_lab_http_target(t) for t in targets):
        raise StrategyPlanError("计划草案 targets 必须是隔离 HTTP(S) 地址")
    return doc


def _plan_phases(plan_doc: Dict[str, Any]) -> set:
    doc = plan_doc.get("doc") if isinstance(plan_doc.get("doc"), dict) else plan_doc
    covered = set()
    ia = doc.get("initial_access")
    if isinstance(ia, dict) and str(ia.get("kind") or "none") not in ("", "none"):
        covered.add("initial_access")
    for phase in ("privilege_escalation", "lateral_movement", "persistence"):
        val = doc.get(phase)
        if isinstance(val, dict) and str(val.get("kind") or "none") not in ("", "none"):
            covered.add(phase)
    coll = doc.get("collection")
    if isinstance(coll, list) and coll:
        covered.add("collection")
    return covered


def align_plan_with_strategy(strategy_doc: Dict[str, Any],
                              plan_doc: Dict[str, Any]) -> Dict[str, Any]:
    """对比策略要求阶段与已签 plan 实际覆盖阶段。"""
    if not isinstance(strategy_doc, dict) or strategy_doc.get("schema") != "kara.strategy/v1":
        raise StrategyPlanError("strategy_doc 必须是 kara.strategy/v1")
    if not isinstance(plan_doc, dict):
        raise StrategyPlanError("plan_doc 必须是对象")
    doc = plan_doc.get("doc") if isinstance(plan_doc.get("doc"), dict) else plan_doc
    required_set = set()
    mapped_actions = []
    for action in strategy_doc.get("actions") or []:
        if not isinstance(action, dict) or str(action.get("state") or "") != "proposed":
            continue
        phase = ACTION_TO_PHASE.get(str(action.get("kind") or ""))
        if not phase:
            continue
        required_set.add(phase)
        mapped_actions.append({
            "action_id": action.get("action_id"),
            "kind": action.get("kind"),
            "phase": phase,
            "score": action.get("score"),
        })
    required = [p for p in PHASE_ORDER if p in required_set]
    covered = _plan_phases(doc)
    covered_required = [p for p in required if p in covered]
    missing = [p for p in required if p not in covered]
    extra = [p for p in PHASE_ORDER if p in covered and p not in required]
    ratio = round(len(covered_required) / len(required), 2) if required else 1.0
    return {
        "schema": SCHEMA_ALIGNMENT,
        "generated_at": _now(),
        "campaign_id": strategy_doc.get("campaign_id") or "",
        "plan_id": doc.get("plan_id") or "",
        "strategy_decision": (strategy_doc.get("summary") or {}).get("decision"),
        "required_phases": required,
        "covered_phases": [p for p in PHASE_ORDER if p in covered],
        "covered_required_phases": covered_required,
        "missing_phases": missing,
        "extra_plan_phases": extra,
        "mapped_actions": mapped_actions,
        "coverage_ratio": ratio,
        "aligned": not missing,
        "note": "aligned=false 表示策略仍有未覆盖阶段；不阻止执行，仅作计划评审依据",
    }


def load_lab_profile(path: str) -> Dict[str, Any]:
    """读取 redteam 自动规划能力画像（kara.redteam-lab-profile/v1）。"""
    p = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(p) or not os.path.isfile(p):
        raise StrategyPlanError(f"lab profile 不是普通文件：{path}")
    if os.lstat(p).st_nlink > 1:
        raise StrategyPlanError("lab profile 拒绝硬链接别名")
    try:
        with open(p, "rb") as fh:
            doc = json.loads(fh.read().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StrategyPlanError(f"lab profile 读取失败：{exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_LAB_PROFILE:
        raise StrategyPlanError("lab profile schema 不符")
    targets = doc.get("targets")
    if not isinstance(targets, list) or not targets or not all(_lab_http_target(t) for t in targets):
        raise StrategyPlanError("lab profile targets 必须是隔离 HTTP(S) 地址")
    for key in ("c2", "initial_access"):
        if not isinstance(doc.get(key), dict):
            raise StrategyPlanError(f"lab profile 缺少 {key} 对象")
    caps = doc.get("capabilities")
    if not isinstance(caps, dict):
        raise StrategyPlanError("lab profile 缺少 capabilities 对象")
    col = doc.get("collection")
    if not isinstance(col, list) or not col:
        raise StrategyPlanError("lab profile collection 必须是非空数组")
    return doc


def _producer_map(profile: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    ia = profile.get("initial_access") or {}
    sid = ia.get("session_id") if isinstance(ia, dict) else None
    if isinstance(sid, str) and sid:
        out[sid] = "initial_access"
    caps = profile.get("capabilities") or {}
    for phase in ("privilege_escalation", "lateral_movement"):
        cap = caps.get(phase)
        if isinstance(cap, dict) and isinstance(cap.get("to_session"), str) and cap["to_session"]:
            out[cap["to_session"]] = phase
    return out


def build_plan_from_strategy(strategy_doc: Dict[str, Any],
                             profile_doc: Dict[str, Any], *,
                             plan_id: str = "") -> Dict[str, Any]:
    """按策略必需阶段 + 环境能力画像自动补全并封印 redteam plan。

    自动补全会依据 from_session / persistence.sessions 追溯前置阶段
    （如 lateral 需要 privilege 的 to_session 时自动包含提权阶段）。
    任何必需能力/会话不满足直接 fail-closed，不生成缺阶段的可执行计划。
    """
    from . import redteam as redteammod  # 延迟导入避免顶层循环

    if not isinstance(strategy_doc, dict) or strategy_doc.get("schema") != "kara.strategy/v1":
        raise StrategyPlanError("strategy_doc 必须是 kara.strategy/v1")
    if not isinstance(profile_doc, dict) or profile_doc.get("schema") != SCHEMA_LAB_PROFILE:
        raise StrategyPlanError("profile_doc 必须是 kara.redteam-lab-profile/v1")
    caps = profile_doc.get("capabilities") or {}
    if not isinstance(caps, dict):
        raise StrategyPlanError("profile_doc.capabilities 必须是对象")
    required = set()
    for action in strategy_doc.get("actions") or []:
        if not isinstance(action, dict) or str(action.get("state") or "") != "proposed":
            continue
        phase = ACTION_TO_PHASE.get(str(action.get("kind") or ""))
        if phase:
            required.add(phase)
    required_phases = [p for p in PHASE_ORDER if p in required]
    if not required_phases:
        raise StrategyPlanError("策略队列没有需要计划覆盖的阶段")
    ia = profile_doc.get("initial_access") or {}
    base_sid = ia.get("session_id") if isinstance(ia, dict) else None
    if not isinstance(base_sid, str) or not base_sid:
        raise StrategyPlanError("profile initial_access 缺少 session_id")
    included = {p for p in required_phases if p != "initial_access"}
    producers = _producer_map(profile_doc)
    for p in list(included):
        if not isinstance(caps.get(p), dict):
            raise StrategyPlanError(f"lab profile 缺少 {p} 能力")
    queue = list(included)
    while queue:
        phase = queue.pop()
        cap = caps.get(phase)
        if not isinstance(cap, dict):
            raise StrategyPlanError(f"lab profile 缺少 {phase} 能力")
        need_sessions: List[str] = []
        if phase in ("privilege_escalation", "lateral_movement"):
            if cap.get("from_session"):
                need_sessions.append(str(cap["from_session"]))
        elif phase == "persistence":
            need_sessions.extend(str(s) for s in (cap.get("sessions") or []))
        for sid in need_sessions:
            if sid == base_sid:
                continue
            producer = producers.get(sid)
            if not producer:
                raise StrategyPlanError(f"lab profile 缺少产出会话 {sid} 的阶段")
            if producer == "initial_access":
                continue
            if producer not in included:
                if not isinstance(caps.get(producer), dict):
                    raise StrategyPlanError(f"lab profile 缺少 {producer} 能力")
                included.add(producer)
                queue.append(producer)
    produced_sessions = {base_sid}
    for p in included:
        cap = caps.get(p)
        if isinstance(cap, dict) and isinstance(cap.get("to_session"), str):
            produced_sessions.add(cap["to_session"])
    collection = [copy.deepcopy(item) for item in (profile_doc.get("collection") or [])
                  if isinstance(item, dict) and item.get("session") in produced_sessions]
    if not collection:
        raise StrategyPlanError("collection 没有匹配已产出会话的采集项")
    phase_objs: Dict[str, Any] = {}
    for phase in ("privilege_escalation", "lateral_movement", "persistence"):
        phase_objs[phase] = (copy.deepcopy(caps[phase]) if phase in included
                             and isinstance(caps.get(phase), dict)
                             else {"kind": "none"})
    basis = "|".join([str(strategy_doc.get("campaign_id") or "")]
                     + list(reversed(required_phases)) + sorted(included))
    pid = plan_id or ("lab-auto-" + hashlib.sha256(basis.encode()).hexdigest()[:10])
    if not PLAN_ID_RE.fullmatch(pid):
        raise StrategyPlanError(f"plan_id 非法：{pid!r}")
    body = {
        "schema": "kara.redteam-plan/v1",
        "data_nature": "synthetic_lab",
        "source": "kara-redteam-lab",
        "plan_id": pid,
        "targets": list(profile_doc["targets"]),
        "c2": copy.deepcopy(profile_doc["c2"]),
        "initial_access": copy.deepcopy(ia),
        "privilege_escalation": phase_objs["privilege_escalation"],
        "lateral_movement": phase_objs["lateral_movement"],
        "persistence": phase_objs["persistence"],
        "collection": collection,
        "rollback": bool(profile_doc.get("rollback", True)),
    }
    try:
        sealed = redteammod.seal_plan_checked(body)
    except Exception as exc:  # RedteamError 等统一转策略错误
        raise StrategyPlanError(f"自动计划校验失败：{exc}") from exc
    return sealed


def format_summary(doc: Dict[str, Any]) -> str:
    """两类文档的统一短摘要（CLI 用）。"""
    if doc.get("schema") == SCHEMA_DRAFT:
        lines = [f"计划草案 · {doc.get('plan_id')} · executable=false · "
                 f"target={','.join(doc.get('targets') or [])}"]
        for s in doc.get("steps") or []:
            lines.append(f"  [{s.get('status')}] {s.get('phase')} <- "
                         f"{s.get('strategy_kind')}（需补：{', '.join(s.get('required_inputs') or [])}）")
        return "\n".join(lines)
    if doc.get("schema") == SCHEMA_ALIGNMENT:
        return (f"策略↔计划对齐 · plan={doc.get('plan_id')} · aligned={doc.get('aligned')} · "
                f"coverage={doc.get('coverage_ratio')} · missing={doc.get('missing_phases') or '无'}")
    return json.dumps(doc, ensure_ascii=False)


__all__ = ["SCHEMA_DRAFT", "SCHEMA_ALIGNMENT", "SCHEMA_LAB_PROFILE",
           "StrategyPlanError", "build_draft", "load_draft",
           "load_lab_profile", "build_plan_from_strategy",
           "align_plan_with_strategy", "format_summary"]
