"""策略自动规划执行控制器（karautopilot）。

流程：读取案件策略 → 依据 lab 能力画像自动补全并封印 redteam plan →
可选执行新一轮 campaign → 读取新案件策略 → 直到无阶段可规划/达到轮次上限。

限制
    * 只在 redteam-lab / synthetic_lab / loopback 隔离目标上自动执行。
    * 能力画像缺失必需阶段/会话时 fail-closed（blocked），绝不生成缺阶段计划。
    * 状态落盘 `autopilot-state.json`，支持 --resume 从已规划/已执行轮次继续。
"""
from __future__ import annotations

import json
import os
import time
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from . import campaign as campmod
from . import strategy as strategymod
from . import strategy_plan as spmod

SCHEMA_AUTOPILOT = "kara.autopilot/v1"


def _state_path(campaign_dir: str) -> str:
    return os.path.join(campaign_dir, "autopilot-state.json")


def _read_state(path: str, campaign_dir: str) -> Optional[Dict[str, Any]]:
    if os.path.islink(path) or not os.path.isfile(path):
        return None
    try:
        doc = campmod._read_json(path)
    except Exception:
        return None
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_AUTOPILOT:
        return None
    return doc


def _save_state(campaign_dir: str, state: Dict[str, Any]) -> None:
    path = _state_path(campaign_dir)
    if os.path.islink(path):
        raise RuntimeError("autopilot-state.json 是符号链接，拒绝写入")
    campmod._atomic_write(path, campmod._dumps(state))


def _mapped_strategy_actions(strategy_doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for a in strategy_doc.get("actions") or []:
        if not isinstance(a, dict) or str(a.get("state") or "") != "proposed":
            continue
        phase = spmod.ACTION_TO_PHASE.get(str(a.get("kind") or ""))
        if phase:
            out.append({"action_id": a.get("action_id"), "kind": a.get("kind"),
                        "phase": phase, "score": a.get("score")})
    return out


def _new_campaign_dirs(inbox: str, before: set) -> List[str]:
    try:
        names = os.listdir(inbox)
    except OSError:
        return []
    out = []
    for name in names:
        if not name.startswith("campaign-"):
            continue
        p = os.path.join(inbox, name)
        if p in before or os.path.islink(p) or not os.path.isdir(p):
            continue
        if os.path.isfile(os.path.join(p, "state.json")):
            out.append(p)
    return sorted(out, key=lambda p: os.path.getmtime(p), reverse=True)


def execute_plan(ctx: Any, profile: Dict[str, Any], plan_path: str, *,
                 budget_seconds: int = 240, timeout: int = 60) -> Dict[str, Any]:
    """调用标准 campaign_runner 执行已签计划（唯一写口，不复制执行逻辑）。"""
    from . import campaign_runner
    inbox = ctx.inboxes[0]
    before = {os.path.join(inbox, n) for n in os.listdir(inbox)} if os.path.isdir(inbox) else set()
    sub_args = SimpleNamespace(
        targets=list(profile.get("targets") or []),
        mode="fingerprint",
        profile="redteam-lab",
        scope="",
        resume="",
        lab_plan="",
        redteam_plan=plan_path,
        observed_bundle="",
        campaign_budget_seconds=int(budget_seconds),
        progress="off",
        timeout=int(timeout),
        parallel=1,
        engine=getattr(getattr(ctx, "args", None), "engine", "") or "",
    )
    rc = campaign_runner.run_campaign(ctx, sub_args)
    new_dirs = _new_campaign_dirs(inbox, before)
    return {"exit_code": int(rc), "campaign_dir": new_dirs[0] if new_dirs else ""}


def plan_only(source_campaign: str, profile: Dict[str, Any], round_no: int,
              out_dir: Optional[str] = None) -> Dict[str, Any]:
    """生成并落盘一轮已签计划；无法规划时返回 blocked 记录。"""
    strategy_doc = strategymod.build_from_campaign_dir(source_campaign)
    mapped = _mapped_strategy_actions(strategy_doc)
    if not mapped:
        return {"status": "completed", "stop_reason": "no_mapped_phases",
                "source_campaign": source_campaign,
                "strategy_decision": (strategy_doc.get("summary") or {}).get("decision"),
                "required_phases": [], "mapped_actions": []}
    try:
        plan = spmod.build_plan_from_strategy(strategy_doc, profile)
    except spmod.StrategyPlanError as exc:
        return {"status": "blocked", "stop_reason": "plan_generation_failed",
                "error": str(exc), "source_campaign": source_campaign,
                "strategy_decision": (strategy_doc.get("summary") or {}).get("decision"),
                "required_phases": sorted({m["phase"] for m in mapped}),
                "mapped_actions": mapped}
    align = spmod.align_plan_with_strategy(strategy_doc, plan)
    if not align.get("aligned"):
        return {"status": "blocked", "stop_reason": "plan_alignment_failed",
                "error": f"自动计划仍缺阶段：{align.get('missing_phases')}",
                "source_campaign": source_campaign,
                "strategy_decision": (strategy_doc.get("summary") or {}).get("decision"),
                "required_phases": align.get("required_phases") or [],
                "mapped_actions": mapped, "alignment": align}
    adir = out_dir or os.path.join(source_campaign, "autopilot")
    os.makedirs(adir, exist_ok=True)
    plan_path = os.path.join(adir, f"round-{round_no:02d}-plan.json")
    if os.path.islink(plan_path):
        raise RuntimeError("自动计划路径是符号链接，拒绝写入")
    campmod._atomic_write(plan_path, campmod._dumps(plan))
    return {
        "status": "planned",
        "round": round_no,
        "source_campaign": source_campaign,
        "strategy_decision": (strategy_doc.get("summary") or {}).get("decision"),
        "required_phases": align.get("required_phases") or [],
        "mapped_actions": mapped,
        "alignment": align,
        "plan_id": plan.get("plan_id"),
        "plan_sha256": plan.get("plan_sha256"),
        "plan_path": os.path.abspath(plan_path),
        "executable": True,
    }


def run_autopilot(ctx: Any, *, campaign_dir: str, profile_path: str,
                  max_rounds: int = 1, execute: bool = False,
                  resume: bool = False, budget_seconds: int = 240,
                  timeout: int = 60) -> Dict[str, Any]:
    root = os.path.abspath(os.path.expanduser(campaign_dir))
    if not os.path.isdir(root):
        raise RuntimeError(f"案件目录不存在：{root}")
    profile = spmod.load_lab_profile(profile_path)
    state_file = _state_path(root)
    state: Optional[Dict[str, Any]] = None
    if resume:
        state = _read_state(state_file, root)
    if state is None:
        state = {
            "schema": SCHEMA_AUTOPILOT,
            "source_campaign": root,
            "profile_path": os.path.abspath(os.path.expanduser(profile_path)),
            "max_rounds": int(max_rounds),
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "status": "running",
            "stop_reason": "",
            "rounds": [],
        }
    state["max_rounds"] = max(int(max_rounds), len(state.get("rounds") or []))
    state["status"] = "running"
    state["stop_reason"] = ""
    # 从已记录轮次恢复：若上轮已执行，从新案件继续；若上轮只规划未执行，先执行它
    rounds = state.setdefault("rounds", [])
    current_campaign = root
    if rounds:
        last = rounds[-1]
        if last.get("status") == "executed" and last.get("campaign_dir"):
            current_campaign = str(last["campaign_dir"])
        elif last.get("status") == "planned":
            if not execute:
                state["status"] = "planned"
                _save_state(root, state)
                return state
            res = execute_plan(ctx, profile, str(last.get("plan_path") or ""),
                               budget_seconds=budget_seconds, timeout=timeout)
            last["exit_code"] = res["exit_code"]
            if res["exit_code"] != 0 or not res["campaign_dir"]:
                last["status"] = "failed"
                state["status"] = "error"
                state["stop_reason"] = "followup_campaign_failed"
                _save_state(root, state)
                return state
            last["status"] = "executed"
            last["campaign_dir"] = res["campaign_dir"]
            current_campaign = res["campaign_dir"]
            _save_state(root, state)
    while len(rounds) < int(max_rounds):
        round_no = len(rounds) + 1
        rec = plan_only(current_campaign, profile, round_no)
        if rec.get("status") == "completed":
            state["status"] = "completed"
            state["stop_reason"] = rec.get("stop_reason") or "no_mapped_phases"
            state["last_campaign"] = current_campaign
            _save_state(root, state)
            return state
        if rec.get("status") != "planned":
            rec["round"] = round_no
            rounds.append(rec)
            state["status"] = "blocked"
            state["stop_reason"] = rec.get("stop_reason") or "plan_generation_failed"
            state["last_campaign"] = current_campaign
            _save_state(root, state)
            return state
        rounds.append(rec)
        _save_state(root, state)
        if not execute:
            state["status"] = "planned"
            state["stop_reason"] = "dry_run"
            state["last_campaign"] = current_campaign
            _save_state(root, state)
            return state
        res = execute_plan(ctx, profile, str(rec["plan_path"]),
                           budget_seconds=budget_seconds, timeout=timeout)
        rec["exit_code"] = res["exit_code"]
        if res["exit_code"] != 0 or not res["campaign_dir"]:
            rec["status"] = "failed"
            state["status"] = "error"
            state["stop_reason"] = "followup_campaign_failed"
            state["last_campaign"] = current_campaign
            _save_state(root, state)
            return state
        rec["status"] = "executed"
        rec["campaign_dir"] = res["campaign_dir"]
        current_campaign = res["campaign_dir"]
        state["last_campaign"] = current_campaign
        _save_state(root, state)
    state["status"] = "completed" if execute else "planned"
    state["stop_reason"] = "max_rounds"
    state["last_campaign"] = current_campaign
    _save_state(root, state)
    return state


__all__ = ["SCHEMA_AUTOPILOT", "plan_only", "execute_plan", "run_autopilot"]
