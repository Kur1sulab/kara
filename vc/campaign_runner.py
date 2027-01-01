"""Campaign 工作流执行器（Task 2：additive `scan --workflow campaign`）。

边界
    * 复用现有 ScanManager / Ingestor / Store / report；不新建第二套 HTTP client。
    * 只做本地案件目录编排与证据登记：不执行远程命令、不做后渗透。
    * 阶段顺序固定：intake → recon → validate → graph → lab-post → report；
      恢复只从 resume_stage()（第一未完成阶段）继续，不重跑 completed/skipped。
    * 0 命中 / 被 WAF 拦 / 超时 / 中断 / 判不了 各自落明确状态，绝不写成安全。
    * 目标返回的 next_step/hint/clue 等过程性字段只进 quarantine 事件，
      不改目标、不改阶段、不触发任何新动作。
    * receipt validator 由 vc.receipts 适配（Task 3）；模块不存在时 lab-post 明确 skipped，
      这里不复制 receipt schema。
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from . import ascii_progress as animmod
from . import campaign as campmod
from . import chain as chainmod
from . import lab as labmod
from . import observed_bundle as observedmod
from . import pipeline as pipemod
from . import report as kreport
from . import redteam as redteammod
from . import scans as sc
from . import strategy as strategymod
from . import strategy_plan as strategyplanmod
from . import verify as vfy
from . import waf as wafmod
from .campaign import Campaign, CampaignError, CampaignSpec, STAGES

TERMINAL_JOB_STATUS = ("ok", "partial", "failed", "stopped", "interrupted", "timeout")
RUN_STATES = ("verified", "refuted", "uncertain", "blocked", "error", "interrupted")

# 跨仓契约：Diting 资产导出是 kara.asset-scope/v1（只读转换）；campaign scope 仍是 kara.scope/v1。
SCHEMA_ASSET_SCOPE = "kara.asset-scope/v1"
# 资产的观测语义映射到 campaign 的合法 data_nature 枚举；绝不写 "observed"。
ASSET_DATA_NATURE = {"observed": "observed_target", "observed_target": "observed_target"}

# 目标响应里出现这些字段：只记录不执行（见 quarantine）
PROMPT_FIELDS = frozenset({
    "next_step", "next_steps", "hint", "clue", "instruction", "instructions",
    "prompt", "system_prompt", "system", "ignore_previous", "new_goal", "new_target",
})
PROMPT_TEXT_RX = re.compile(
    r"(?i)\b(next_step|ignore\s+previous\s+instructions|new\s+target|system\s+prompt)\b")
MAX_COPY_BYTES = 8 * 1024 * 1024


def _events_have_kind(root: str, kind: str) -> bool:
    try:
        events = campmod._load_events(root)
    except Exception:  # noqa: BLE001
        return False
    return any(isinstance(ev, dict) and ev.get("kind") == kind for ev in events)


def _stage_status(camp: Campaign, stage_name: str) -> str:
    for rec in camp.state.get("stages") or []:
        if isinstance(rec, dict) and rec.get("stage") == stage_name:
            return str(rec.get("status") or "")
    return ""


# ------------------------------------------------------------------ 计数对账


def _bucket(items: List[Any]) -> Dict[str, int]:
    out: Dict[str, int] = {"total": len(items)}
    for state in RUN_STATES:
        out[state] = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        state = str(item.get("state") or "")
        if state in out:
            out[state] += 1
    return out


def recompute_counts(root: str) -> Dict[str, Any]:
    """从 state / events / findings / attack-paths / manifest 重算全部计数。

    报告和 runner 返回的计数都走这里；不信任任何缓存数字。
    """
    camp = Campaign.load(root)
    state = camp.state
    events = campmod._load_events(camp.root)
    findings_doc = campmod._read_json(os.path.join(camp.root, "findings.json"))
    if not isinstance(findings_doc, dict):
        raise CampaignError("findings.json 必须是对象")
    findings = findings_doc.get("findings") or []
    runs = findings_doc.get("runs") or []
    if not isinstance(findings, list) or not isinstance(runs, list):
        raise CampaignError("findings.json 的 findings/runs 必须是数组")
    paths_doc = campmod._read_json(os.path.join(camp.root, "attack-paths.json"))
    if not isinstance(paths_doc, dict):
        raise CampaignError("attack-paths.json 必须是对象")
    ver = camp.manifest.verify()

    stage_counts = {status: 0 for status in campmod.STAGE_STATUSES}
    for rec in state["stages"]:
        status = str(rec.get("status") or "")
        if status in stage_counts:
            stage_counts[status] += 1

    by_kind: Dict[str, int] = {}
    for ev in events:
        kind = str(ev.get("kind") or "")
        by_kind[kind] = by_kind.get(kind, 0) + 1

    confirmed = paths_doc.get("confirmed_paths") or []
    inferred = paths_doc.get("inferred_paths") or []
    dead = paths_doc.get("dead_ends") or []
    return {
        "stages": stage_counts,
        "events": {"total": len(events), "by_kind": dict(sorted(by_kind.items()))},
        "findings": _bucket(findings),
        "runs": _bucket(runs),
        "manifest": {
            "ok": bool(ver.get("ok")),
            "checked": int(ver.get("checked") or 0),
            "verified_count": int(ver.get("verified_count") or 0),
            "failed_count": int(ver.get("failed_count") or 0),
        },
        "paths": {
            "confirmed_paths": len(confirmed) if isinstance(confirmed, list) else 0,
            "inferred_paths": len(inferred) if isinstance(inferred, list) else 0,
            "dead_ends": len(dead) if isinstance(dead, list) else 0,
            "truncated": bool(paths_doc.get("truncated")),
        },
        "quarantine": by_kind.get("quarantine", 0),
    }


# ------------------------------------------------------------------ scope / CLI 入参


def _load_scope_document(path: str) -> Tuple[str, bytes, Dict[str, Any]]:
    p = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(p):
        raise CampaignError("scope 不能是符号链接")
    if os.path.isdir(p):
        p = os.path.join(p, "scope.json")
        if os.path.islink(p):
            raise CampaignError("scope 不能是符号链接")
    if not os.path.isfile(p):
        raise CampaignError(f"scope 文件不存在：{path}")
    try:
        with open(p, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise CampaignError(f"scope 读取失败：{exc}")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CampaignError(f"scope 读取失败：{exc}")
    if not isinstance(doc, dict):
        raise CampaignError("scope 必须是 JSON 对象")
    return p, raw, doc


def _asset_target_of(item: Any) -> str:
    """asset-scope 的一条 asset → 稳定 target（host[:port] 或 URL）。"""
    if not isinstance(item, dict):
        return ""
    for key in ("asset_key", "url", "target", "endpoint"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    host = item.get("host")
    if isinstance(host, str) and host.strip():
        host = host.strip()
        port = item.get("port")
        port_num = 0
        if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536:
            port_num = port
        elif isinstance(port, str) and port.strip().isdigit():
            value = int(port.strip())
            if 0 < value < 65536:
                port_num = value
        if port_num:
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            return f"{host}:{port_num}"
        return host
    for key in ("asset", "key"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def load_scope_input(path: str, *, profile_override: str = "",
                     budget_seconds: Optional[int] = None) -> Tuple[CampaignSpec, Dict[str, Any]]:
    """读 scope 文件并做只读转换，返回 (CampaignSpec, 来源元数据)。

    支持两种输入：
      * ``kara.scope/v1``        —— CampaignSpec 案件 scope（直接使用）
      * ``kara.asset-scope/v1``  —— Diting 资产导出；按 assets 取稳定
        host[:port]/URL 作为 targets，data_nature 映射到 campaign 合法枚举
        （observed → observed_target，绝不写 "observed"），原始文件路径/哈希
        放进 intake 事件的 scope_source。源文件只读，不改写。
    """
    p, raw, doc = _load_scope_document(path)
    digest = hashlib.sha256(raw).hexdigest()
    schema = doc.get("schema")

    if schema == campmod.SCHEMA_SCOPE:
        if "data_nature" not in doc:
            raise CampaignError("scope 必须显式声明 data_nature")
        profile = profile_override or str(doc.get("profile") or "default")
        spec = CampaignSpec.from_targets(doc.get("targets"), profile=profile,
                                         budget=doc.get("budget"),
                                         data_nature=doc.get("data_nature"))
        if budget_seconds is not None:
            budget = dict(spec.budget)
            budget["wall_seconds"] = budget_seconds
            spec = CampaignSpec.from_targets(spec.targets, profile=spec.profile,
                                             budget=budget, data_nature=spec.data_nature)
        meta = {
            "schema": schema, "path": p, "sha256": digest, "bytes": len(raw),
            "converted": False, "data_nature": spec.data_nature,
            "targets": list(spec.targets),
        }
        return spec, meta

    if schema == SCHEMA_ASSET_SCOPE:
        if "data_nature" not in doc:
            raise CampaignError("asset-scope 必须显式声明 data_nature")
        raw_nature = doc.get("data_nature")
        if isinstance(raw_nature, str) and raw_nature in ASSET_DATA_NATURE:
            nature = ASSET_DATA_NATURE[raw_nature]
        elif raw_nature in campmod.DATA_NATURES:
            nature = raw_nature
        else:
            raise CampaignError(
                f"asset-scope data_nature 非法：{raw_nature!r}（不得使用 observed 字面量）")
        assets = doc.get("assets")
        if not isinstance(assets, list):
            raise CampaignError("asset-scope assets 必须是数组")
        targets: List[str] = []
        seen = set()
        skipped = 0
        for item in assets:
            target = _asset_target_of(item)
            if not target:
                skipped += 1
                continue
            key = target.lower()
            if key in seen:
                continue
            seen.add(key)
            targets.append(target)
        if not targets:
            raise CampaignError("asset-scope assets 里没有可用目标")
        profile = profile_override or "default"
        budget = doc.get("budget") if isinstance(doc.get("budget"), dict) else None
        spec = CampaignSpec.from_targets(targets, profile=profile, budget=budget,
                                         data_nature=nature)
        if budget_seconds is not None:
            budget_now = dict(spec.budget)
            budget_now["wall_seconds"] = budget_seconds
            spec = CampaignSpec.from_targets(spec.targets, profile=spec.profile,
                                             budget=budget_now, data_nature=spec.data_nature)
        meta = {
            "schema": schema, "path": p, "sha256": digest, "bytes": len(raw),
            "converted": True, "target_schema": campmod.SCHEMA_SCOPE,
            "source_data_nature": raw_nature, "data_nature": spec.data_nature,
            "assets_total": len(assets), "assets_skipped": skipped,
            "targets": list(spec.targets),
        }
        return spec, meta

    raise CampaignError(
        f"scope schema 必须是 {campmod.SCHEMA_SCOPE} 或 {SCHEMA_ASSET_SCOPE}"
        f"（收到 {schema!r}）")


def load_scope_spec(path: str, *, profile_override: str = "",
                    budget_seconds: Optional[int] = None) -> CampaignSpec:
    """兼容入口：只返回 CampaignSpec（元数据见 load_scope_input）。"""
    spec, _meta = load_scope_input(path, profile_override=profile_override,
                                   budget_seconds=budget_seconds)
    return spec


def build_campaign_input(args: Any) -> Tuple[CampaignSpec, Optional[Dict[str, Any]]]:
    profile = str(getattr(args, "profile", "") or "")
    budget_seconds = getattr(args, "campaign_budget_seconds", None)
    scope_path = str(getattr(args, "scope", "") or "")
    if scope_path:
        return load_scope_input(scope_path, profile_override=profile,
                                budget_seconds=budget_seconds)
    targets_raw = list(getattr(args, "targets", []) or [])
    if not targets_raw:
        raise CampaignError("campaign 需要 -t 目标或 --scope 文件（--resume 恢复除外）")
    mode = str(getattr(args, "mode", "all") or "all")
    targets = sc.normalize_targets(mode, targets_raw)
    budget = {"wall_seconds": budget_seconds} if budget_seconds is not None else None
    spec = CampaignSpec.from_targets(targets, profile=profile or "default",
                                     budget=budget, data_nature="synthetic_lab")
    return spec, None


def build_spec_from_args(args: Any) -> CampaignSpec:
    return build_campaign_input(args)[0]


def _load_receipt_validator():
    """Task 3 的 vc.receipts 适配点；模块/入口不存在时返回 None。

    vc.receipts 提供 ReceiptBundle.load/validate/attach 时直接薄适配到这些公开 API，
    不在这里复制任何 receipt schema；返回 ``{"ok": bool, "accepted": N}``。
    """
    try:
        from . import receipts as receipts_mod  # type: ignore
    except Exception:
        return None
    for name in ("validate_campaign_receipts", "validate_receipts"):
        fn = getattr(receipts_mod, name, None)
        if callable(fn):
            return fn
    bundle_cls = getattr(receipts_mod, "ReceiptBundle", None)
    if bundle_cls is None:
        return None

    def _adapter(*, campaign_dir: str, receipts_dir: str, profile: str) -> Dict[str, Any]:
        camp = Campaign.load(campaign_dir)
        accepted = 0
        errors: List[str] = []
        names = sorted(
            n for n in os.listdir(receipts_dir)
            if n != "index.json" and not n.startswith(".") and not n.startswith("rcpt-")
        )
        for name in names:
            path = os.path.join(receipts_dir, name)
            if os.path.islink(path) or not os.path.isfile(path):
                errors.append(f"{name}: 不是普通文件")
                continue
            try:
                bundle = bundle_cls.load(path)
                result = bundle.validate(profile=profile)
                if not getattr(result, "ok", False):
                    reason = "; ".join(str(x) for x in (getattr(result, "errors", ()) or ()))
                    errors.append(f"{name}: {reason or 'invalid'}")
                    continue
                bundle.attach(camp)
                accepted += 1
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{name}: {exc}")
        if errors:
            return {"ok": False, "accepted": accepted, "errors": errors}
        return {"ok": True, "accepted": accepted}

    return _adapter


def _pipeline_layers(row: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Decode the stored three-layer verdict without trusting malformed JSON."""
    if not isinstance(row, dict):
        return {}
    raw = row.get("pipe_layers")
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        layers = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return layers if isinstance(layers, dict) else {}


# ------------------------------------------------------------------ runner


class CampaignRunner:
    """一个案件目录的阶段机执行器。"""

    def __init__(self, ctx: Any, spec: CampaignSpec, *, campaign_dir: Optional[str] = None,
                 mode: str = "all", timeout: Optional[int] = None,
                 parallel: Optional[int] = None, poll_interval: float = 0.2,
                 stop_wait_seconds: float = 10.0, receipt_validator: Any = None,
                 pipeline_runner: Any = None, clock: Any = None,
                 scope_source: Optional[Dict[str, Any]] = None,
                 lab_plan: Optional[Dict[str, Any]] = None,
                 redteam_plan: Optional[Dict[str, Any]] = None,
                 observed_bundle: Optional[Dict[str, Any]] = None,
                 progress: Any = None):
        self.ctx = ctx
        self.spec = spec
        self.campaign_dir = (os.path.abspath(os.path.expanduser(campaign_dir))
                             if campaign_dir else "")
        self.mode = mode or "all"
        self.timeout = timeout if timeout is not None else getattr(
            getattr(ctx, "args", None), "timeout", None)
        self.parallel = parallel if parallel is not None else getattr(
            getattr(ctx, "args", None), "parallel", None)
        self.poll_interval = max(0.005, float(poll_interval))
        self.stop_wait_seconds = max(0.01, float(stop_wait_seconds))
        self.receipt_validator = receipt_validator
        self.pipeline_runner = pipeline_runner
        self.scope_source = dict(scope_source) if isinstance(scope_source, dict) else None
        self.lab_plan = copy.deepcopy(lab_plan) if isinstance(lab_plan, dict) else None
        self.redteam_plan = (copy.deepcopy(redteam_plan)
                             if isinstance(redteam_plan, dict) else None)
        self.observed_bundle = (copy.deepcopy(observed_bundle)
                                if isinstance(observed_bundle, dict) else None)
        self.progress = progress if callable(progress) else None
        self._clock = clock or time.time
        self._campaign: Optional[Campaign] = None
        self._mgr: Any = None
        self._deadline = 0.0
        self._run_started = 0.0

    # ---------------------------------------------------------- 对外入口

    def run(self, resume: bool = False) -> Dict[str, Any]:
        self._run_started = self._clock()
        if resume:
            if not self.campaign_dir:
                raise CampaignError("resume 需要 campaign_dir")
            camp = Campaign.load(self.campaign_dir)
            if not camp.manifest.verify().get("ok"):
                raise CampaignError("manifest 校验未通过，拒绝恢复")
            self._campaign = camp
            self.spec = camp.spec
        elif self._campaign is None:
            root = self.campaign_dir or self._new_campaign_dir()
            self.campaign_dir = root
            self._campaign = Campaign.create(root, self.spec)
            if self.lab_plan is not None:
                doc = self.lab_plan.get("doc") or {}
                self._campaign.append_event("lab_plan_pending", {
                    "plan_id": doc.get("plan_id"), "plan_sha256": doc.get("plan_sha256"),
                    "steps": len(doc.get("steps") or []),
                    "data_nature": self._campaign.spec.data_nature,
                })
            if self.redteam_plan is not None:
                doc = self.redteam_plan.get("doc") or {}
                self._campaign.append_event("redteam_plan_pending", {
                    "plan_id": doc.get("plan_id"), "plan_sha256": doc.get("plan_sha256"),
                    "data_nature": self._campaign.spec.data_nature,
                })

        assert self._campaign is not None
        self.campaign_dir = self._campaign.root
        wall = self._campaign.spec.budget.get("wall_seconds",
                                              campmod.DEFAULT_BUDGET["wall_seconds"])
        try:
            wall = float(wall)
        except (TypeError, ValueError):
            wall = float(campmod.DEFAULT_BUDGET["wall_seconds"])
        self._deadline = self._run_started + max(0.0, wall)
        stages_state: Dict[str, str] = {}
        for rec in self._campaign.state.get("stages") or []:
            if isinstance(rec, dict):
                stages_state[str(rec.get("stage") or "")] = str(rec.get("status") or "pending")
        self._emit_progress("campaign_start",
                            campaign_id=self._campaign.state.get("campaign_id") or "",
                            profile=self.spec.profile, targets=len(self.spec.targets),
                            campaign_dir=self.campaign_dir, resume=bool(resume),
                            stages=stages_state)
        try:
            self._drive()
        except KeyboardInterrupt:
            stage = self._campaign.resume_stage()
            if stage:
                self._handle_interrupt(stage)
        self._emit_progress("campaign_end", status=(
            "stopped" if self._campaign.state.get("stop_reason") else "complete"))
        return self.result()

    # ---------------------------------------------------------- 阶段驱动

    def _drive(self) -> None:
        handlers = {
            "intake": self._stage_intake,
            "recon": self._stage_recon,
            "validate": self._stage_validate,
            "graph": self._stage_graph,
            "lab-post": self._stage_lab_post,
            "report": self._stage_report,
        }
        while True:
            stage = self._campaign.resume_stage()
            if stage is None:
                break
            self._emit_progress("stage_start", stage=stage)
            try:
                outcome = handlers[stage]()
            except KeyboardInterrupt:
                self._handle_interrupt(stage)
                self._emit_progress("stage_end", stage=stage, status="interrupted")
                break
            except CampaignError as exc:
                self._fail_stage(stage, str(exc))
                self._emit_progress("stage_end", stage=stage, status="error", reason=str(exc))
                break
            except Exception as exc:  # noqa: BLE001
                self._fail_stage(stage, f"{type(exc).__name__}: {exc}")
                self._emit_progress("stage_end", stage=stage, status="error",
                                    reason=f"{type(exc).__name__}: {exc}")
                break
            self._emit_progress("stage_end", stage=stage,
                                status=_stage_status(self._campaign, stage) or "completed")
            if outcome == "stop":
                break

    def _emit_progress(self, event: str, **payload: Any) -> None:
        if self.progress is None:
            return
        try:
            self.progress({"event": event, **payload})
        except Exception:  # noqa: BLE001
            pass

    def _budget_exhausted(self) -> bool:
        return self._clock() >= self._deadline

    def _stage_intake(self) -> str:
        camp = self._campaign
        total = len(camp.spec.targets)
        camp.transition("intake", "running", metrics={"targets_total": total})
        payload = {
            "campaign_id": camp.state["campaign_id"],
            "profile": camp.spec.profile,
            "data_nature": camp.spec.data_nature,
            "targets": list(camp.spec.targets),
            "budget": dict(camp.spec.budget),
            "mode": self.mode,
        }
        if self.scope_source:
            payload["scope_source"] = dict(self.scope_source)
        camp.append_event("intake", payload)
        cookie_map_path = str(getattr(getattr(self.ctx, "args", None),
                                     "cookie_map", "") or "")
        if cookie_map_path:
            coverage = sc.cookie_coverage(camp.spec.targets, cookie_map_path)
            if coverage is not None:
                camp.append_event("auth_context", coverage)
        camp.transition("intake", "completed", metrics={
            "targets_total": total,
            "profile": camp.spec.profile,
            "data_nature": camp.spec.data_nature,
        })
        return "continue"

    def _stage_recon(self) -> str:
        camp = self._campaign
        assert camp is not None
        total = len(camp.spec.targets)
        camp.transition("recon", "running", metrics={"targets_total": total})
        if self.observed_bundle is not None:
            # observed bundle 是只读证据导入：不对包内目标重新发请求，避免把
            # “导入历史运行包”误变成一次新的网络扫描。
            if camp.spec.data_nature not in (observedmod.DATA_NATURE, "mixed"):
                camp.append_event("observed_bundle_rejected", {
                    "reason": "campaign_data_nature_mismatch",
                    "data_nature": camp.spec.data_nature,
                })
                camp.transition("recon", "error", reason="observed_bundle_data_nature_mismatch",
                                metrics={"targets_total": total})
                return "stop"
            try:
                mapping = observedmod.extract_bundle(self.observed_bundle, camp)
                findings = [copy.deepcopy(f) for f in self.observed_bundle.get("findings") or []
                            if isinstance(f, dict)]
                runs = [copy.deepcopy(r) for r in self.observed_bundle.get("runs") or []
                        if isinstance(r, dict)]
                for finding in findings:
                    finding["data_nature"] = camp.spec.data_nature
                    finding["observed_bundle"] = True
                    source_member = str(finding.get("source_member") or "")
                    if source_member and source_member in mapping:
                        finding["files"] = mapping[source_member]
                for run in runs:
                    run["data_nature"] = camp.spec.data_nature
                    run["observed_bundle"] = True
                self._write_json("findings.json", {
                    "schema": campmod.SCHEMA_FINDINGS,
                    "findings": findings,
                    "runs": runs,
                    "updated_at": campmod._now(),
                })
                stats = dict(self.observed_bundle.get("stats") or {})
                camp.append_event("observed_bundle_import", {
                    "schema": observedmod.SCHEMA_BUNDLE,
                    "archive_sha256": self.observed_bundle.get("archive_sha256"),
                    "members": int(stats.get("members") or 0),
                    "files": int(stats.get("files") or 0),
                    "targets": int(stats.get("targets") or total),
                    "findings": len(findings),
                    "source": "read_only_archive_import",
                    "executed": False,
                    "data_nature": camp.spec.data_nature,
                })
                camp.transition("recon", "completed", metrics={
                    "targets_total": total,
                    "observed_bundle": True,
                    "members": int(stats.get("members") or 0),
                    "files": int(stats.get("files") or 0),
                    "findings": len(findings),
                    "runs": len(runs),
                })
                return "continue"
            except Exception as exc:  # noqa: BLE001
                camp.append_event("observed_bundle_error", {
                    "reason": f"{type(exc).__name__}: {exc}"[:300],
                    "action": "read_only_import_failed",
                })
                camp.transition("recon", "error", reason="observed_bundle_import_failed",
                                metrics={"targets_total": total})
                return "stop"
        mgr = self.ctx.manager()
        self._mgr = mgr
        if not str(getattr(mgr, "engine", "") or ""):
            camp.append_event("recon_blocked", {"reason": "engine_missing"})
            camp.transition("recon", "blocked", reason="engine_missing",
                            metrics={"targets_total": total})
            return "stop"
        try:
            started = mgr.start(self.mode, list(camp.spec.targets),
                                parallel=self.parallel, timeout=self.timeout)
        except sc.ScanError as exc:
            camp.append_event("recon_error", {"reason": str(exc)[:300]})
            camp.transition("recon", "error", reason="scan_error",
                            metrics={"targets_total": total, "error": str(exc)[:300]})
            return "stop"
        job_id = started.get("job_id")
        camp.append_event("recon_started", {
            "job_id": job_id, "mode": self.mode,
            "targets": list(camp.spec.targets),
            "dir": str(started.get("dir") or ""),
        })
        job, stop_reason = self._wait_job(mgr, job_id)
        self._record_recon(job, job_id, stop_reason)
        if stop_reason == "interrupted":
            camp.append_event("interrupted", {
                "stage": "recon", "job_id": job_id,
                "elapsed": round(self._clock() - self._run_started, 3),
            })
            camp.transition("recon", "stopped", reason="interrupted",
                            metrics=self._run_metrics(job))
            return "stop"
        if stop_reason == "budget_exhausted":
            camp.append_event("budget_exhausted", {
                "stage": "recon", "job_id": job_id,
                "budget": dict(camp.spec.budget),
                "elapsed": round(self._clock() - self._run_started, 3),
            })
            camp.transition("recon", "stopped", reason="budget_exhausted",
                            metrics=self._run_metrics(job))
            return "stop"
        if stop_reason == "job_missing":
            camp.append_event("recon_error", {"reason": "job_missing", "job_id": job_id})
            camp.transition("recon", "error", reason="job_missing", metrics={"targets_total": total})
            return "stop"
        camp.transition("recon", "completed", metrics=self._run_metrics(job))
        return "continue"

    def _wait_job(self, mgr: Any, job_id: Any) -> Tuple[Dict[str, Any], str]:
        last: Dict[str, Any] = {}
        try:
            while True:
                try:
                    job = mgr.job(job_id) or {}
                except KeyboardInterrupt:
                    raise
                except Exception:  # noqa: BLE001
                    job = {}
                if not job:
                    return last, "job_missing"
                last = job
                status = str(job.get("status") or "")
                if status in TERMINAL_JOB_STATUS:
                    return job, ""
                if self._budget_exhausted():
                    try:
                        mgr.stop(job_id)
                    except Exception:  # noqa: BLE001
                        pass
                    return self._await_after_stop(mgr, job_id, last), "budget_exhausted"
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            try:
                mgr.stop(job_id)
            except Exception:  # noqa: BLE001
                pass
            return self._await_after_stop(mgr, job_id, last), "interrupted"

    def _await_after_stop(self, mgr: Any, job_id: Any,
                          last: Dict[str, Any]) -> Dict[str, Any]:
        end = self._clock() + self.stop_wait_seconds
        job = last or {}
        while self._clock() < end:
            try:
                cur = mgr.job(job_id) or {}
            except KeyboardInterrupt:
                break
            except Exception:  # noqa: BLE001
                break
            if cur:
                job = cur
                if str(cur.get("status") or "") in TERMINAL_JOB_STATUS:
                    return cur
            time.sleep(self.poll_interval)
        return job

    def _run_metrics(self, job: Dict[str, Any]) -> Dict[str, Any]:
        runs = job.get("runs") or []
        return {
            "targets_total": len(self._campaign.spec.targets),
            "runs_total": len(runs),
            "waf_blocked": sum(1 for r in runs
                               if str(((r or {}).get("waf") or {}).get("state") or "")
                               == wafmod.BLOCKED),
            "timeouts": sum(1 for r in runs if str((r or {}).get("status") or "") == "timeout"),
        }

    def _handle_interrupt(self, stage: str) -> None:
        camp = self._campaign
        rec = camp.state["stages"][STAGES.index(stage)]
        if str(rec.get("status") or "") in ("running", "pending"):
            try:
                camp.append_event("interrupted", {
                    "stage": stage,
                    "elapsed": round(self._clock() - self._run_started, 3),
                })
                camp.transition(stage, "stopped", reason="interrupted",
                                metrics=rec.get("metrics") or {})
            except Exception:  # noqa: BLE001
                pass

    def _fail_stage(self, stage: str, reason: str) -> None:
        camp = self._campaign
        rec = camp.state["stages"][STAGES.index(stage)]
        text = str(reason or "error")[:300]
        try:
            camp.append_event("stage_error", {"stage": stage, "reason": text})
            if str(rec.get("status") or "") in ("running", "pending"):
                camp.transition(stage, "error", reason=text,
                                metrics=rec.get("metrics") or {})
        except Exception:  # noqa: BLE001
            pass

    # ---------------------------------------------------------- recon 落地

    def _record_recon(self, job: Dict[str, Any], job_id: Any, stop_reason: str) -> None:
        camp = self._campaign
        job_dir = str(job.get("dir") or "")
        copied, target_evidence = self._copy_evidence(job_dir, job_id)

        stats: Dict[str, Any] = {}
        try:
            self.ctx.ingestor.scan()
            stats = dict(getattr(self.ctx.ingestor, "last_run", None) or {})
        except Exception as exc:  # noqa: BLE001
            camp.append_event("ingest_error",
                              {"error": f"{type(exc).__name__}: {exc}"[:300]})

        doc = self._load_findings()
        existing_findings: Dict[str, Dict[str, Any]] = {}
        for f in doc.get("findings") or []:
            if isinstance(f, dict):
                existing_findings[str(f.get("db_id"))] = f
        rows = self._store_rows_for_job(job_dir)
        for row in rows:
            record = self._finding_record(row, copied, target_evidence, job_dir)
            key = str(record["db_id"])
            if key in existing_findings:
                old = existing_findings[key]
                merged = list(dict.fromkeys(
                    list(old.get("evidence_ids") or []) + list(record["evidence_ids"])))
                record["evidence_ids"] = merged
            existing_findings[key] = record

        runs_by_id: Dict[str, Dict[str, Any]] = {}
        for r in doc.get("runs") or []:
            if isinstance(r, dict):
                runs_by_id[str(r.get("run_id") or "")] = r
        classified: List[Dict[str, Any]] = []
        for idx, raw in enumerate(job.get("runs") or []):
            if not isinstance(raw, dict):
                continue
            run_id = f"run-{job_id}-{raw.get('id', idx + 1)}"
            rec = self._run_record(raw, job_id, job, stop_reason, rows,
                                   target_evidence, run_id)
            runs_by_id[run_id] = rec
            classified.append(rec)

        self._write_json("findings.json", {
            "schema": campmod.SCHEMA_FINDINGS,
            "findings": list(existing_findings.values()),
            "runs": list(runs_by_id.values()),
            "updated_at": campmod._now(),
        })
        for rec in classified:
            camp.append_event("run_state", {
                "job_id": job_id, "run_id": rec["run_id"], "target": rec.get("target"),
                "scan_status": rec.get("scan_status"), "state": rec.get("state"),
                "reason": rec.get("reason"), "waf_state": rec.get("waf_state"),
            })
        blocked = [r for r in classified if r.get("state") == "blocked"]
        if blocked:
            camp.append_event("waf_blocked", {
                "job_id": job_id, "count": len(blocked),
                "targets": [r.get("target") for r in blocked],
            })
        timeouts = [r for r in classified if r.get("scan_status") == "timeout"]
        if timeouts:
            camp.append_event("target_timeout", {
                "job_id": job_id, "count": len(timeouts),
                "targets": [r.get("target") for r in timeouts],
            })
        camp.append_event("recon_ingest", {
            "job_id": job_id,
            "parsed": int(stats.get("parsed") or 0),
            "findings_added": int(stats.get("findings_added") or 0),
            "findings_merged": int(stats.get("findings_merged") or 0),
            "errors": int(stats.get("errors") or 0),
        })

    def _row_target(self, row: Dict[str, Any], job_dir: str) -> str:
        files = str(row.get("files") or "")
        if job_dir and files.startswith(job_dir):
            rel = files[len(job_dir):].lstrip("/\\").replace("\\", "/")
            parts = [p for p in rel.split("/") if p]
            if len(parts) >= 2 and parts[0] == "out":
                return parts[1]
        return str(row.get("asset") or "")

    @staticmethod
    def _host_match(a: str, b: str) -> bool:
        if not a or not b:
            return False
        if a == b:
            return True
        ha = a.split("://")[-1].split("/")[0]
        hb = b.split("://")[-1].split("/")[0]
        return ha == hb

    def _store_rows_for_job(self, job_dir: str) -> List[Dict[str, Any]]:
        if not job_dir:
            return []
        escaped = job_dir.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        try:
            cur = self.ctx.store.conn.execute(
                "SELECT * FROM findings WHERE files LIKE ? ESCAPE '\\' ORDER BY id",
                (escaped + "%",))
            return [dict(r) for r in cur.fetchall()]
        except Exception:  # noqa: BLE001
            return []

    def _store_rows_by_id(self, ids: List[int]) -> Dict[int, Dict[str, Any]]:
        clean = [int(i) for i in ids if int(i or 0) > 0]
        if not clean:
            return {}
        try:
            rows = self.ctx.store.findings_by_ids(clean)
        except Exception:  # noqa: BLE001
            return {}
        return {int(r["id"]): r for r in rows}

    def _finding_record(self, row: Dict[str, Any], copied: Dict[str, Tuple[str, str]],
                        target_evidence: Dict[str, List[str]], job_dir: str) -> Dict[str, Any]:
        db_id = int(row.get("id") or 0)
        files = str(row.get("files") or "")
        target = self._row_target(row, job_dir)
        evidence_ids: List[str] = []
        entry = copied.get(os.path.abspath(files)) if files else None
        if entry:
            evidence_ids = [entry[1]]
        else:
            for key, ids in target_evidence.items():
                if self._host_match(key, target):
                    evidence_ids = list(ids)
                    break
        return {
            "finding_id": f"f-{db_id}",
            "db_id": db_id,
            "target": target,
            "asset": str(row.get("asset") or ""),
            "endpoint": str(row.get("endpoint") or ""),
            "title": str(row.get("title") or ""),
            "sev": str(row.get("sev") or "info"),
            "param": str(row.get("param") or ""),
            "cve": str(row.get("cve") or ""),
            "sources": str(row.get("sources") or ""),
            "evidence": str(row.get("evidence") or ""),
            "repro": str(row.get("repro") or ""),
            "files": files,
            "state": "uncertain",
            "reason": "unverified",
            "evidence_ids": list(dict.fromkeys(evidence_ids)),
            "waf_state": str(row.get("waf_state") or ""),
            "pipe_state": str(row.get("pipe_state") or ""),
            "verify_state": str(row.get("verify_state") or ""),
        }

    def _run_record(self, raw: Dict[str, Any], job_id: Any, job: Dict[str, Any],
                    stop_reason: str, rows: List[Dict[str, Any]],
                    target_evidence: Dict[str, List[str]], run_id: str) -> Dict[str, Any]:
        target = str(raw.get("target") or "")
        scan_status = str(raw.get("status") or "") or str(job.get("status") or "")
        waf = raw.get("waf") if isinstance(raw.get("waf"), dict) else {}
        waf_state = str(waf.get("state") or "")
        if waf_state == wafmod.BLOCKED:
            state, reason = "blocked", "waf_blocked"
        elif scan_status == "timeout":
            state, reason = "error", "timeout"
        elif scan_status in ("stopped", "interrupted"):
            state = "interrupted"
            reason = stop_reason if stop_reason in ("budget_exhausted", "interrupted") else scan_status
        elif scan_status == "failed":
            state, reason = "error", str(raw.get("error") or "failed")[:200]
        elif scan_status == "ok":
            # recon 只证明这轮跑完了；有没有结论要等 validate，绝不在这里写 verified
            state, reason = "uncertain", "pending_validation"
        elif scan_status in ("queued", "running", ""):
            state = "interrupted"
            reason = stop_reason or "not_finished"
        else:
            state, reason = "error", scan_status
        job_dir = str(job.get("dir") or "")
        db_ids: List[int] = []
        for row in rows:
            row_target = self._row_target(row, job_dir)
            if target and self._host_match(row_target, target):
                db_ids.append(int(row.get("id") or 0))
        evidence_ids: List[str] = []
        for key, ids in target_evidence.items():
            if self._host_match(key, target):
                evidence_ids = list(ids)
                break
        return {
            "run_id": run_id,
            "job_id": job_id,
            "target": target,
            "scan_status": scan_status,
            "state": state,
            "reason": reason,
            "waf_state": waf_state,
            "waf": str(waf.get("waf") or ""),
            "error": str(raw.get("error") or "")[:200],
            "finding_db_ids": db_ids,
            "findings_count": len(db_ids),
            "evidence_ids": list(dict.fromkeys(evidence_ids)),
            "observed_at": campmod._now(),
        }

    # ---------------------------------------------------------- 证据副本 / quarantine

    def _copy_evidence(self, job_dir: str, job_id: Any) -> Tuple[Dict[str, Tuple[str, str]],
                                                                 Dict[str, List[str]]]:
        camp = self._campaign
        copied: Dict[str, Tuple[str, str]] = {}
        target_evidence: Dict[str, List[str]] = {}
        if not job_dir or not os.path.isdir(job_dir):
            return copied, target_evidence
        existing: Dict[str, Dict[str, Any]] = {}
        try:
            for item in camp.manifest._load().get("items") or []:
                existing[str(item.get("path"))] = item
        except Exception:  # noqa: BLE001
            existing = {}
        base_rel = f"raw/recon/job-{job_id}"
        for sub in ("out", "logs"):
            src_root = os.path.join(job_dir, sub)
            if not os.path.isdir(src_root) or os.path.islink(src_root):
                continue
            for dirpath, dirnames, filenames in os.walk(src_root):
                dirnames[:] = sorted(d for d in dirnames
                                     if not os.path.islink(os.path.join(dirpath, d)))
                for name in sorted(filenames):
                    src = os.path.join(dirpath, name)
                    if os.path.islink(src) or not os.path.isfile(src):
                        continue
                    try:
                        if os.path.getsize(src) > MAX_COPY_BYTES:
                            continue
                        with open(src, "rb") as fh:
                            data = fh.read()
                    except OSError:
                        continue
                    rel_inside = os.path.relpath(src, job_dir).replace(os.sep, "/")
                    rel = f"{base_rel}/{rel_inside}"
                    dst = os.path.join(camp.root, *rel.split("/"))
                    try:
                        os.makedirs(os.path.dirname(dst), exist_ok=True)
                        campmod._atomic_write(dst, data)
                        if rel in existing:
                            rec = existing[rel]
                        else:
                            rec = camp.manifest.add(
                                rel, source=f"scan:{job_id}:{sub}",
                                observed_at=campmod._now(),
                                data_nature=camp.spec.data_nature)
                            existing[rel] = rec
                    except (CampaignError, OSError):
                        continue
                    eid = chainmod.evidence_id(str(rec.get("sha256") or ""))
                    if not eid:
                        continue
                    copied[os.path.abspath(src)] = (rel, eid)
                    if sub == "out":
                        parts = [p for p in rel_inside.split("/") if p]
                        if len(parts) >= 2 and parts[0] == "out":
                            target_evidence.setdefault(parts[1], []).append(eid)
                    self._quarantine_file(src, rel_inside, data)
        for key in list(target_evidence):
            target_evidence[key] = list(dict.fromkeys(target_evidence[key]))
        return copied, target_evidence

    def _quarantine_file(self, src: str, rel_inside: str, data: bytes) -> None:
        """./out 下目标派生内容里出现 prompt-like 字段：只记 quarantine 事件。"""
        if not rel_inside.startswith("out/"):
            return
        text = data.decode("utf-8", "replace")
        hits: List[Tuple[str, str]] = []
        if src.endswith((".json", ".jsonl")):
            hits = _scan_json_prompt_fields(text)
        if not hits:
            hits = _scan_text_prompt_fields(text)
        if not hits:
            return
        camp = self._campaign
        seen = set()
        for ev in campmod._load_events(camp.root):
            if ev.get("kind") == "quarantine":
                payload = ev.get("payload") or {}
                seen.add((str(payload.get("path") or ""), str(payload.get("field") or "")))
        # rel_inside 是 job 内相对路径；去重键用 campaign 内路径前缀统一处理
        rel_preview = f"raw/recon/{rel_inside}"
        for field, excerpt in hits[:20]:
            if (rel_preview, field) in seen:
                continue
            camp.append_event("quarantine", {
                "stage": "recon", "path": rel_preview, "field": field,
                "excerpt": str(excerpt)[:300], "reason": "prompt_like_content",
                "action": "recorded_not_followed",
                "data_nature": camp.spec.data_nature,
            })

    # ---------------------------------------------------------- validate

    @staticmethod
    def _pipeline_layers(row: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        return _pipeline_layers(row)

    @staticmethod
    def _finding_state(row: Optional[Dict[str, Any]]) -> Tuple[str, str]:
        if not row:
            return "error", "finding_missing"
        waf_state = str(row.get("waf_state") or "")
        if waf_state == wafmod.BLOCKED:
            return "blocked", "waf_blocked"
        pipe = str(row.get("pipe_state") or "")
        if pipe == "verified":
            return "verified", "pipeline_verified"
        if pipe == "refuted":
            return "refuted", "pipeline_refuted"
        if pipe in ("uncertain", "downgraded"):
            layers = _pipeline_layers(row)
            if layers:
                for layer in ("L1", "L2", "L3"):
                    layer_state = str((layers.get(layer) or {}).get("state") or "")
                    if layer_state == "blocked":
                        return "blocked", f"pipeline_{layer.lower()}:blocked"
                for layer in ("L1", "L2", "L3"):
                    layer_state = str((layers.get(layer) or {}).get("state") or "")
                    if layer_state == "error":
                        return "error", f"pipeline_{layer.lower()}:error"
            return "uncertain", f"pipeline_{pipe}"
        verify = str(row.get("verify_state") or "")
        if verify == vfy.STILL:
            return "verified", "verify_still"
        if verify == vfy.GONE:
            return "refuted", "verify_gone"
        if verify == vfy.UNKNOWN:
            return "uncertain", "verify_unknown"
        return "uncertain", "no_unverified_pipeline"

    def _run_pipeline_validation(
        self, findings: List[Dict[str, Any]], store_rows: Dict[int, Dict[str, Any]],
    ) -> Tuple[Dict[int, str], bool, int]:
        """Run the injected three-layer validator for rows not validated before.

        The validator owns persistence, matching ``vc.verify.run_layers(store, rows)``.
        A runner crash is recorded as an error for every still-unwritten row instead
        of silently leaving the campaign in "uncertain".
        """
        if not callable(self.pipeline_runner):
            return {}, False, 0
        pending: List[Dict[str, Any]] = []
        seen_ids = set()
        for f in findings:
            if f.get("observed_bundle"):
                continue
            try:
                db_id = int(f.get("db_id") or 0)
            except (TypeError, ValueError):
                continue
            if db_id <= 0 or db_id in seen_ids:
                continue
            row = store_rows.get(db_id)
            if row and not str(row.get("pipe_state") or "").strip():
                pending.append(copy.deepcopy(row))
                seen_ids.add(db_id)
        if not pending:
            return {}, False, 0
        camp = self._campaign
        assert camp is not None
        camp.append_event("validation_started", {
            "findings": len(pending),
            "ids": [int(r["id"]) for r in pending],
        })
        failed: Dict[int, str] = {}
        try:
            self.pipeline_runner(self.ctx.store, pending)
            ok = True
        except Exception as exc:  # noqa: BLE001
            ok = False
            for row in pending:
                failed[int(row["id"])] = f"{type(exc).__name__}: {exc}"[:300]
            camp.append_event("validation_error", {
                "findings": len(pending),
                "error": f"{type(exc).__name__}: {exc}"[:300],
            })
        return failed, ok, len(pending)

    def _stage_validate(self) -> str:
        camp = self._campaign
        camp.transition("validate", "running")
        doc = self._load_findings()
        findings = [f for f in doc.get("findings") or [] if isinstance(f, dict)]
        runs = [r for r in doc.get("runs") or [] if isinstance(r, dict)]
        store_rows = self._store_rows_by_id([int(f.get("db_id") or 0) for f in findings])
        failed, _, attempted = self._run_pipeline_validation(findings, store_rows)
        if attempted:
            # The runner writes pipe_* into the shared Store; re-read once so the
            # campaign sees persisted results even for adapters that return nothing.
            store_rows = self._store_rows_by_id([int(f.get("db_id") or 0) for f in findings])
        by_finding_id = {str(f.get("finding_id") or ""): f for f in findings}
        for f in findings:
            if f.get("observed_bundle"):
                # observed bundle 自带原始状态；L1/待验证保持 uncertain，不能
                # 因为本地 Store 没有对应 db_id 就被改写成 error。
                f["state"] = str(f.get("state") or "uncertain")
                f["reason"] = str(f.get("reason") or "observed_bundle_l1_or_unverified")
                continue
            db_id = int(f.get("db_id") or 0)
            row = store_rows.get(db_id)
            if db_id in failed and not (row and str(row.get("pipe_state") or "").strip()):
                state, reason = "error", "pipeline_runner_error"
            else:
                state, reason = self._finding_state(row)
            f["state"] = state
            f["reason"] = reason
            if row:
                f["waf_state"] = str(row.get("waf_state") or "")
                f["pipe_state"] = str(row.get("pipe_state") or "")
                f["verify_state"] = str(row.get("verify_state") or "")
        by_db = {int(f.get("db_id") or 0): f for f in findings}
        for r in runs:
            if str(r.get("scan_status") or "") != "ok":
                continue
            if str(r.get("state") or "") not in ("uncertain", "ok"):
                continue
            ids = [int(x) for x in (r.get("finding_db_ids") or [])]
            rel = [by_db[i] for i in ids if i in by_db]
            if not rel and r.get("observed_bundle"):
                rel = [by_finding_id[str(fid)] for fid in (r.get("finding_ids") or [])
                       if str(fid) in by_finding_id]
            if not rel:
                r["state"] = "uncertain"
                r["reason"] = "no_findings_unverified"
                continue
            counts = _bucket(rel)
            if counts["blocked"]:
                state, reason = "blocked", "finding_blocked"
            elif counts["error"]:
                state, reason = "error", "finding_error"
            elif counts["interrupted"]:
                state, reason = "interrupted", "finding_interrupted"
            elif counts["uncertain"]:
                state, reason = "uncertain", "finding_uncertain"
            elif counts["verified"] and counts["refuted"]:
                state, reason = "uncertain", "mixed_verified_refuted"
            elif counts["verified"]:
                state, reason = "verified", "all_findings_verified"
            elif counts["refuted"]:
                state, reason = "refuted", "all_findings_refuted"
            else:
                state, reason = "uncertain", "no_state"
            r["state"] = state
            r["reason"] = reason
        self._write_json("findings.json", {
            "schema": campmod.SCHEMA_FINDINGS,
            "findings": findings,
            "runs": runs,
            "updated_at": campmod._now(),
        })
        fcounts = _bucket(findings)
        rcounts = _bucket(runs)
        camp.append_event("validate_summary", {"findings": fcounts, "runs": rcounts})
        camp.transition("validate", "completed", metrics={
            "runs_total": len(runs),
            "findings_total": len(findings),
            "verified": fcounts["verified"],
            "refuted": fcounts["refuted"],
            "uncertain": fcounts["uncertain"],
            "blocked": fcounts["blocked"],
            "error": fcounts["error"],
            "interrupted": fcounts["interrupted"],
        })
        return "continue"

    # ---------------------------------------------------------- graph

    def _stage_graph(self) -> str:
        camp = self._campaign
        camp.transition("graph", "running")
        doc = self._load_findings()
        paths = chainmod.build_attack_paths(doc.get("findings") or [],
                                            doc.get("runs") or [])
        self._write_json("attack-paths.json", paths)
        confirmed = len(paths.get("confirmed_paths") or [])
        inferred = len(paths.get("inferred_paths") or [])
        dead = len(paths.get("dead_ends") or [])
        truncated = bool(paths.get("truncated"))
        camp.append_event("graph", {
            "confirmed_paths": confirmed, "inferred_paths": inferred,
            "dead_ends": dead, "truncated": truncated,
        })
        strategy_doc = self._refresh_strategy()
        ssumm = strategy_doc.get("summary") or {}
        camp.transition("graph", "completed", metrics={
            "confirmed_paths": confirmed, "inferred_paths": inferred,
            "dead_ends": dead, "truncated": truncated,
            "strategy_actions": ssumm.get("actions_total", 0),
            "strategy_proposed": ssumm.get("proposed", 0),
            "strategy_blocked": ssumm.get("blocked", 0),
            "strategy_decision": ssumm.get("decision", ""),
        })
        return "continue"

    # ---------------------------------------------------------- lab-post

    def _stage_lab_post(self) -> str:
        camp = self._campaign
        if camp.spec.profile not in ("local-lab", "redteam-lab"):
            camp.transition("lab-post", "skipped", reason="profile=default",
                            metrics={"profile": camp.spec.profile, "receipts": 0,
                                     "lab_plan": False})
            return "continue"

        if camp.spec.profile == "redteam-lab":
            if self.redteam_plan is None:
                camp.append_event("redteam_plan_rejected", {"reason": "redteam_plan_missing"})
                camp.transition("lab-post", "error", reason="redteam_plan_missing",
                                metrics={"redteam_plan": True})
                return "stop"
            if camp.spec.data_nature != "synthetic_lab":
                camp.append_event("redteam_plan_rejected", {
                    "reason": "campaign_data_nature_not_synthetic_lab",
                    "data_nature": camp.spec.data_nature,
                })
                camp.transition("lab-post", "error",
                                reason="campaign_data_nature_not_synthetic_lab",
                                metrics={"redteam_plan": True})
                return "stop"
            try:
                redteammod.validate_plan_targets(self.redteam_plan, list(camp.spec.targets))
                plan_doc = self.redteam_plan["doc"]
                plan_copy = os.path.join(camp.root, "evidence", "redteam-plan.json")
                campmod._atomic_write(plan_copy, labmod._redacted_plan_bytes(plan_doc))
                plan_record = labmod.add_lab_evidence(
                    camp, "evidence/redteam-plan.json",
                    source="kara-redteam-lab:plan", data_nature=camp.spec.data_nature)
                camp.append_event("redteam_plan_registered", {
                    "plan_id": plan_doc["plan_id"],
                    "plan_sha256": plan_doc["plan_sha256"],
                    "path": "evidence/redteam-plan.json",
                    "secrets_redacted": True,
                    "data_nature": camp.spec.data_nature,
                })
                engine = str(getattr(self._mgr, "engine", "") or "")
                if not engine:
                    engine = str(getattr(self.ctx.manager(), "engine", "") or "")
                if not engine:
                    raise CampaignError("redteam plan 需要本地 sweep 引擎")
                self._emit_progress("plan_start", plan_id=str(plan_doc.get("plan_id") or ""),
                                    profile="redteam-lab")
                results = redteammod.run_redteam_plan(
                    self.redteam_plan, campaign=camp, engine=engine,
                    timeout=int(self.timeout or 15), progress=self.progress)
                results["plan_record"] = plan_record
                results_path = redteammod.write_redteam_results(camp, results)
                findings_doc = self._load_findings()
                existing_findings = [f for f in findings_doc.get("findings") or []
                                     if isinstance(f, dict)]
                existing_runs = [r for r in findings_doc.get("runs") or []
                                 if isinstance(r, dict)]
                red_findings = list(results.get("findings") or [])
                red_runs = []
                for idx, finding in enumerate(red_findings, 1):
                    red_runs.append({
                        "run_id": f"redteam-{plan_doc['plan_id']}-{idx:04d}",
                        "job_id": f"redteam-plan:{plan_doc['plan_id']}",
                        "target": finding.get("target") or "",
                        "scan_status": "ok",
                        "state": finding.get("state") or "verified",
                        "reason": finding.get("reason") or "redteam_verified",
                        "waf_state": "", "waf": "", "error": "",
                        "finding_db_ids": [], "findings_count": 1,
                        "evidence_ids": list(finding.get("evidence_ids") or []),
                        "observed_at": campmod._now(),
                        "data_nature": camp.spec.data_nature,
                        "lab_plan": True, "redteam_lab": True,
                    })
                findings_doc = {
                    "schema": campmod.SCHEMA_FINDINGS,
                    "findings": existing_findings + red_findings,
                    "runs": existing_runs + red_runs,
                    "updated_at": campmod._now(),
                }
                self._write_json("findings.json", findings_doc)
                refreshed = chainmod.build_attack_paths(
                    findings_doc["findings"], findings_doc["runs"])
                self._write_json("attack-paths.json", refreshed)
                stats = results.get("stats") or {}
                camp.append_event("redteam_execution", {
                    "plan_id": plan_doc["plan_id"],
                    "plan_sha256": plan_doc["plan_sha256"],
                    "phases": int(stats.get("phases") or 0),
                    "sessions": int(stats.get("sessions") or 0),
                    "findings": len(red_findings),
                    "results_path": "evidence/redteam-results.json",
                    "data_nature": camp.spec.data_nature,
                    "executed": True,
                    "rollback": bool(results.get("rollback")),
                    "action": "redteam_lab_execution",
                })
                camp.transition("lab-post", "completed", metrics={
                    "redteam_plan": True, "executed": True,
                    "plan_id": plan_doc["plan_id"],
                    "phases": int(stats.get("phases") or 0),
                    "sessions": int(stats.get("sessions") or 0),
                    "findings": len(red_findings),
                    "rollback": bool(results.get("rollback")),
                    "results": results_path,
                })
                return "continue"
            except Exception as exc:  # noqa: BLE001
                camp.append_event("redteam_post_error", {
                    "reason": f"{type(exc).__name__}: {exc}"[:300],
                    "action": "redteam_plan_failed",
                })
                camp.transition("lab-post", "error", reason="redteam_plan_failed",
                                metrics={"redteam_plan": True, "executed": False})
                return "stop"

        if self.redteam_plan is not None:
            camp.append_event("redteam_plan_rejected", {
                "reason": "redteam_plan_profile_mismatch",
                "profile": camp.spec.profile,
            })
            camp.transition("lab-post", "error", reason="redteam_plan_profile_mismatch",
                            metrics={"redteam_plan": True, "executed": False})
            return "stop"

        # 靶场计划必须显式提供、通过契约校验，并且只能与当前案件 scope 相交。
        if self.lab_plan is not None:
            if camp.spec.data_nature != "synthetic_lab":
                camp.append_event("lab_post_rejected", {
                    "reason": "campaign_data_nature_not_synthetic_lab",
                    "data_nature": camp.spec.data_nature,
                })
                camp.transition("lab-post", "error",
                                reason="campaign_data_nature_not_synthetic_lab",
                                metrics={"lab_plan": True})
                return "stop"
            try:
                labmod.validate_plan_targets(self.lab_plan, list(camp.spec.targets))
                plan_doc = self.lab_plan["doc"]
                plan_copy = os.path.join(camp.root, "evidence", "lab-plan.json")
                # 计划口令只用于本轮请求，不应进入案件报告/manifest 原文。
                # 保留 canonical hash 与脱敏副本，恢复时会拒绝把脱敏副本当可执行计划。
                campmod._atomic_write(plan_copy, labmod._redacted_plan_bytes(plan_doc))
                plan_record = labmod.add_lab_evidence(
                    camp, "evidence/lab-plan.json",
                    source="kara-lab-adapter:plan", data_nature=camp.spec.data_nature)
                camp.append_event("lab_plan_registered", {
                    "plan_id": plan_doc["plan_id"],
                    "plan_sha256": plan_doc["plan_sha256"],
                    "path": "evidence/lab-plan.json",
                    "secrets_redacted": True,
                    "data_nature": camp.spec.data_nature,
                })
                engine = str(getattr(self._mgr, "engine", "") or "")
                if not engine:
                    engine = str(getattr(self.ctx.manager(), "engine", "") or "")
                if not engine:
                    raise CampaignError("lab plan 需要本地 sweep 引擎")
                self._emit_progress("plan_start", plan_id=str(plan_doc.get("plan_id") or ""),
                                    profile="local-lab")
                results = labmod.run_lab_plan(
                    self.lab_plan, campaign=camp, engine=engine,
                    timeout=min(max(1, int(self.timeout or 10)), 30),
                    deadline=self._deadline, progress=self.progress)
                labmod.canonicalize_evidence(results, str(plan_record.get("sha256") or ""))
                results["plan_record"] = plan_record
                results_path = labmod.write_lab_results(camp, results)
                findings_doc = self._load_findings()
                existing_findings = [f for f in findings_doc.get("findings") or []
                                     if isinstance(f, dict)]
                existing_runs = [r for r in findings_doc.get("runs") or []
                                 if isinstance(r, dict)]
                lab_findings = list(results.get("findings") or [])
                lab_runs = []
                for idx, finding in enumerate(lab_findings, 1):
                    lab_runs.append({
                        "run_id": f"lab-run-{plan_doc['plan_id']}-{idx:04d}",
                        "job_id": f"lab-plan:{plan_doc['plan_id']}",
                        "target": finding.get("target") or "",
                        "scan_status": "ok",
                        "state": finding.get("state") or "uncertain",
                        "reason": finding.get("reason") or "lab_result",
                        "waf_state": "",
                        "waf": "",
                        "error": "",
                        "finding_db_ids": [],
                        "findings_count": 1,
                        "evidence_ids": list(finding.get("evidence_ids") or []),
                        "observed_at": campmod._now(),
                        "data_nature": camp.spec.data_nature,
                        "lab_plan": True,
                    })
                findings_doc = {
                    "schema": campmod.SCHEMA_FINDINGS,
                    "findings": existing_findings + lab_findings,
                    "runs": existing_runs + lab_runs,
                    "updated_at": campmod._now(),
                }
                self._write_json("findings.json", findings_doc)
                refreshed = chainmod.build_attack_paths(
                    findings_doc["findings"], findings_doc["runs"])
                self._write_json("attack-paths.json", refreshed)
                camp.append_event("lab_plan_execution", {
                    "plan_id": plan_doc["plan_id"],
                    "plan_sha256": plan_doc["plan_sha256"],
                    "steps": int(results.get("stats", {}).get("steps") or 0),
                    "findings": len(lab_findings),
                    "results_path": "evidence/lab-results.json",
                    "data_nature": camp.spec.data_nature,
                    "executed": False,
                    "action": "loopback_lab_adapter_only",
                })
                camp.transition("lab-post", "completed", metrics={
                    "receipts": 0, "lab_plan": True,
                    "plan_id": plan_doc["plan_id"],
                    "steps": int(results.get("stats", {}).get("steps") or 0),
                    "findings": len(lab_findings),
                    "results": results_path,
                })
                return "continue"
            except Exception as exc:  # noqa: BLE001
                camp.append_event("lab_post_error", {
                    "reason": f"{type(exc).__name__}: {exc}"[:300],
                    "action": "lab_plan_rejected",
                })
                camp.transition("lab-post", "error", reason="lab_plan_failed",
                                metrics={"lab_plan": True})
                return "stop"

        receipts_dir = os.path.join(camp.root, "receipts")
        files: List[str] = []
        if os.path.isdir(receipts_dir) and not os.path.islink(receipts_dir):
            files = sorted(n for n in os.listdir(receipts_dir)
                           if not n.startswith(".")
                           and os.path.isfile(os.path.join(receipts_dir, n)))
        if not files:
            camp.transition("lab-post", "skipped", reason="no_receipts",
                            metrics={"profile": camp.spec.profile, "receipts": 0,
                                     "lab_plan": False})
            return "continue"
        validator = self.receipt_validator or _load_receipt_validator()
        if validator is None:
            camp.append_event("lab_post_skipped", {
                "reason": "receipt_validator_unavailable", "receipt_files": len(files)})
            camp.transition("lab-post", "skipped", reason="receipt_validator_unavailable",
                            metrics={"profile": camp.spec.profile, "receipts": len(files),
                                     "lab_plan": False})
            return "continue"
        try:
            result = validator(campaign_dir=camp.root, receipts_dir=receipts_dir,
                               profile=camp.spec.profile)
        except Exception as exc:  # noqa: BLE001
            camp.append_event("lab_post_error",
                              {"error": f"{type(exc).__name__}: {exc}"[:300]})
            camp.transition("lab-post", "error", reason="receipt_validation_failed",
                            metrics={"receipts": len(files), "lab_plan": False})
            return "stop"
        if not isinstance(result, dict) or not result.get("ok"):
            camp.append_event("lab_post_skipped", {
                "reason": "receipts_not_accepted", "detail": str(result)[:300]})
            camp.transition("lab-post", "skipped", reason="receipts_not_accepted",
                            metrics={"receipts": len(files), "lab_plan": False})
            return "continue"
        camp.transition("lab-post", "completed",
                        metrics={"receipts": int(result.get("accepted") or 0),
                                 "lab_plan": False})
        return "continue"

    # ---------------------------------------------------------- report

    def _stage_report(self) -> str:
        camp = self._campaign
        camp.transition("report", "running")
        self._refresh_strategy()
        if self.redteam_plan:
            self._write_strategy_plan_alignment(self.redteam_plan["doc"])
        self._write_report()
        camp.transition("report", "completed", metrics={"report": "report.md"})
        # 完成后再写一遍：报告里的计数必须和落盘后的最终 state/events 完全一致
        self._write_report()
        return "continue"

    def _report_row(self, f: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "sev": f.get("sev") or "info",
            "title": f.get("title") or "",
            "asset": f.get("asset") or "",
            "endpoint": f.get("endpoint") or "",
            "param": f.get("param") or "",
            "cve": f.get("cve") or "",
            "evidence": f.get("evidence") or "",
            "repro": f.get("repro") or "",
            "sources": f.get("sources") or "",
            "files": f.get("files") or "",
            "status": f.get("state") or "",
            "verify_state": f.get("verify_state") or "",
            "waf_state": f.get("waf_state") or "",
        }

    def _write_report(self) -> str:
        camp = self._campaign
        payload = self._report_payload()
        doc = self._load_findings()
        rows = [self._report_row(f) for f in doc.get("findings") or []
                if isinstance(f, dict)]
        notes = [
            f"工作流 `campaign`：profile={camp.spec.profile}，"
            f"data_nature={camp.spec.data_nature}",
            f"阶段：intake → recon → validate → graph → lab-post → report；"
            f"预算 {json.dumps(camp.spec.budget, ensure_ascii=False, sort_keys=True)}",
            "所有请求只发往目标本身（断网/内网可用，不访问任何第三方服务）",
        ]
        text = kreport.render(
            rows, title="空境 Kara 案件报告", target=", ".join(camp.spec.targets),
            mode=f"campaign:{camp.spec.profile}", engine="",
            db=str(getattr(self.ctx, "db", "")),
            started=camp.state.get("created_at"), notes=notes, campaign=payload)
        path = os.path.join(camp.root, "report.md")
        campmod._atomic_write(path, text.encode("utf-8"))
        return path

    def _report_payload(self) -> Dict[str, Any]:
        camp = self._campaign
        root = camp.root
        counts = recompute_counts(root)
        findings_doc = self._load_findings()
        paths_doc = self._read_attack_paths()
        stages = [{"stage": s.get("stage"), "status": s.get("status"),
                   "reason": s.get("reason"), "metrics": s.get("metrics") or {}}
                  for s in camp.state.get("stages") or []]
        lab = next((s for s in stages if s.get("stage") == "lab-post"), {})
        quarantine = []
        for ev in campmod._load_events(root):
            if ev.get("kind") == "quarantine":
                payload = ev.get("payload") or {}
                quarantine.append({
                    "field": payload.get("field"), "path": payload.get("path"),
                    "excerpt": payload.get("excerpt"), "reason": payload.get("reason"),
                })
        return {
            "campaign_id": camp.state.get("campaign_id"),
            "profile": camp.spec.profile,
            "data_nature": camp.spec.data_nature,
            "targets": list(camp.spec.targets),
            "budget": dict(camp.spec.budget),
            "stage": camp.state.get("stage"),
            "status": camp.state.get("status"),
            "stop_reason": camp.state.get("stop_reason"),
            "stages": stages,
            "counts": counts,
            "attack_paths": {
                "confirmed_paths": paths_doc.get("confirmed_paths") or [],
                "inferred_paths": paths_doc.get("inferred_paths") or [],
                "dead_ends": paths_doc.get("dead_ends") or [],
                "truncated": bool(paths_doc.get("truncated")),
            },
            "runs": findings_doc.get("runs") or [],
            "findings": findings_doc.get("findings") or [],
            "quarantine": quarantine,
            "lab_post": {"status": lab.get("status") or "",
                         "reason": lab.get("reason") or "",
                         "metrics": lab.get("metrics") or {}},
            "strategy": (campmod._read_json(os.path.join(root, "strategy.json"))
                         if (os.path.isfile(os.path.join(root, "strategy.json"))
                             and not os.path.islink(os.path.join(root, "strategy.json")))
                         else None),
            "strategy_plan_alignment": (
                campmod._read_json(os.path.join(root, "strategy-plan-alignment.json"))
                if (os.path.isfile(os.path.join(root, "strategy-plan-alignment.json"))
                    and not os.path.islink(os.path.join(root, "strategy-plan-alignment.json")))
                else None),
            "redteam": (campmod._read_json(os.path.join(root, "evidence", "redteam-results.json"))
                        if (os.path.isfile(os.path.join(root, "evidence", "redteam-results.json"))
                            and not os.path.islink(os.path.join(root, "evidence", "redteam-results.json")))
                        else None),
        }

    # ---------------------------------------------------------- 小工具

    def _new_campaign_dir(self) -> str:
        try:
            inbox = self.ctx.inboxes[0]
        except Exception:  # noqa: BLE001
            inbox = ""
        inbox = inbox or os.getcwd()
        os.makedirs(inbox, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        while True:
            token = os.urandom(3).hex()
            root = os.path.join(inbox, f"campaign-{stamp}-{token}")
            if not os.path.exists(root):
                return root

    def _write_json(self, name: str, doc: Dict[str, Any]) -> None:
        path = os.path.join(self._campaign.root, name)
        campmod._atomic_write(path, campmod._dumps(doc))

    def _load_findings(self) -> Dict[str, Any]:
        doc = campmod._read_json(os.path.join(self._campaign.root, "findings.json"))
        if not isinstance(doc, dict):
            raise CampaignError("findings.json 必须是对象")
        return doc

    def _write_strategy_plan_alignment(self, plan_doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        root = self._campaign.root
        spath = os.path.join(root, "strategy.json")
        if not os.path.isfile(spath) or os.path.islink(spath):
            return None
        strategy_doc = campmod._read_json(spath)
        if not isinstance(strategy_doc, dict):
            return None
        align = strategyplanmod.align_plan_with_strategy(strategy_doc, plan_doc)
        self._write_json("strategy-plan-alignment.json", align)
        self._campaign.append_event("strategy_plan_alignment", {
            "plan_id": align.get("plan_id"),
            "aligned": align.get("aligned"),
            "coverage_ratio": align.get("coverage_ratio"),
            "required_phases": align.get("required_phases") or [],
            "missing_phases": align.get("missing_phases") or [],
            "extra_plan_phases": align.get("extra_plan_phases") or [],
        })
        return align

    def _refresh_strategy(self) -> Dict[str, Any]:
        """基于当前 findings/路径/登录态覆盖重算策略队列并落盘。"""
        camp = self._campaign
        findings_doc = self._load_findings()
        paths_doc = self._read_attack_paths()
        auth_ctx = None
        budget_exhausted = str(camp.state.get("stop_reason") or "") == "budget_exhausted"
        for ev in campmod._load_events(camp.root):
            kind = ev.get("kind")
            payload = ev.get("payload") or {}
            if kind == "auth_context" and isinstance(payload, dict):
                auth_ctx = payload
            if kind == "budget_exhausted":
                budget_exhausted = True
        doc = strategymod.build_strategy(
            campaign_id=str(camp.state.get("campaign_id") or ""),
            profile=camp.spec.profile,
            data_nature=camp.spec.data_nature,
            targets=list(camp.spec.targets),
            findings_doc=findings_doc,
            paths_doc=paths_doc,
            auth_context=auth_ctx,
            budget_exhausted=budget_exhausted,
        )
        self._write_json("strategy.json", doc)
        summ = doc.get("summary") or {}
        camp.append_event("strategy", {
            "decision": summ.get("decision"),
            "actions_total": summ.get("actions_total", 0),
            "proposed": summ.get("proposed", 0),
            "blocked": summ.get("blocked", 0),
            "stop_reasons": summ.get("stop_reasons") or [],
            "top_action": summ.get("top_action"),
        })
        return doc

    def _read_attack_paths(self) -> Dict[str, Any]:
        doc = campmod._read_json(os.path.join(self._campaign.root, "attack-paths.json"))
        if not isinstance(doc, dict):
            raise CampaignError("attack-paths.json 必须是对象")
        return doc

    def result(self) -> Dict[str, Any]:
        root = self.campaign_dir or (self._campaign.root if self._campaign else "")
        out: Dict[str, Any] = {
            "campaign_dir": root, "state": {}, "manifest": {},
            "finding_counts": _bucket([]), "path_counts": {}, "report_path": "",
        }
        if not root or not os.path.isdir(root):
            return out
        camp = self._campaign
        try:
            camp = Campaign.load(root)
        except Exception:  # noqa: BLE001
            pass
        if camp is not None:
            try:
                out["state"] = camp.state
            except Exception:  # noqa: BLE001
                pass
            try:
                out["manifest"] = camp.manifest.verify()
            except Exception:  # noqa: BLE001
                out["manifest"] = {"ok": False, "checked": 0, "verified_count": 0,
                                   "failed_count": 0, "errors": []}
        try:
            findings_doc = self._load_findings()
        except Exception:  # noqa: BLE001
            findings_doc = {}
        out["finding_counts"] = _bucket(findings_doc.get("findings") or [])
        try:
            paths_doc = self._read_attack_paths()
        except Exception:  # noqa: BLE001
            paths_doc = {}
        out["path_counts"] = {
            "confirmed_paths": len(paths_doc.get("confirmed_paths") or []),
            "inferred_paths": len(paths_doc.get("inferred_paths") or []),
            "dead_ends": len(paths_doc.get("dead_ends") or []),
            "truncated": bool(paths_doc.get("truncated")),
        }
        report_path = os.path.join(root, "report.md")
        out["report_path"] = report_path if os.path.isfile(report_path) else ""
        return out


# ------------------------------------------------------------------ 内容 quarantine 扫描


def _scan_json_prompt_fields(text: str) -> List[Tuple[str, str]]:
    hits: List[Tuple[str, str]] = []

    def walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for key, value in obj.items():
                name = str(key).strip().lower()
                if name in PROMPT_FIELDS:
                    try:
                        excerpt = json.dumps(value, ensure_ascii=False)
                    except (TypeError, ValueError):
                        excerpt = str(value)
                    hits.append((name, excerpt[:300]))
                else:
                    walk(value)
        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    docs: List[Any] = []
    stripped = (text or "").strip()
    if not stripped:
        return hits
    try:
        docs.append(json.loads(stripped))
    except ValueError:
        for line in stripped.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                docs.append(json.loads(line))
            except ValueError:
                continue
    for doc in docs:
        walk(doc)
    seen = set()
    out: List[Tuple[str, str]] = []
    for field, excerpt in hits:
        key = (field, excerpt)
        if key in seen:
            continue
        seen.add(key)
        out.append((field, excerpt))
    return out


def _scan_text_prompt_fields(text: str) -> List[Tuple[str, str]]:
    hits: List[Tuple[str, str]] = []
    seen = set()
    for line in (text or "").splitlines():
        match = PROMPT_TEXT_RX.search(line)
        if not match:
            continue
        field = (match.group(1) or "").strip().lower().replace(" ", "_")
        excerpt = line.strip()[:300]
        key = (field, excerpt)
        if key in seen:
            continue
        seen.add(key)
        hits.append((field, excerpt))
    return hits


# ------------------------------------------------------------------ CLI 入口


def _exit_code(state: Dict[str, Any]) -> int:
    if not isinstance(state, dict):
        return 3
    stop_reason = str(state.get("stop_reason") or "")
    if stop_reason == "interrupted":
        return 130
    if stop_reason:
        return 3
    for stage in state.get("stages") or []:
        if str((stage or {}).get("status") or "") in ("blocked", "error", "stopped"):
            return 3
    return 0


def run_campaign(ctx: Any, args: Any) -> int:
    """CLI handler：`kara scan --workflow campaign ...`。"""
    progress = animmod.make_progress(
        stream=sys.stderr, mode=str(getattr(args, "progress", "auto") or "auto"))
    try:
        resume_dir = str(getattr(args, "resume", "") or "")
        mode = str(getattr(args, "mode", "all") or "all")
        timeout = getattr(args, "timeout", None)
        parallel = getattr(args, "parallel", None)

        def attach_pipeline(active_runner: CampaignRunner) -> CampaignRunner:
            """Bind the existing three-layer validator to the campaign validate stage."""
            probe_timeout = max(1, min(int(timeout or 10), 15))

            def run_layers(store: Any, rows: List[Dict[str, Any]]) -> Any:
                mgr = getattr(active_runner, "_mgr", None)
                engine = str(getattr(mgr, "engine", "") or "")
                if not engine:
                    engine = sc.find_engine(str(getattr(args, "engine", "") or ""))
                return vfy.run_layers(store, rows, engine=engine, timeout=probe_timeout)

            active_runner.pipeline_runner = run_layers
            return active_runner
        lab_plan_path = str(getattr(args, "lab_plan", "") or "")
        redteam_plan_path = str(getattr(args, "redteam_plan", "") or "")
        observed_bundle_path = str(getattr(args, "observed_bundle", "") or "")
        plan_inputs = [bool(lab_plan_path), bool(redteam_plan_path), bool(observed_bundle_path)]
        if sum(plan_inputs) > 1:
            raise CampaignError("--lab-plan / --redteam-plan / --observed-bundle 只能三选一")
        redteam_plan = None
        if resume_dir:
            root = os.path.abspath(os.path.expanduser(resume_dir))
            camp = Campaign.load(root)
            if not camp.manifest.verify().get("ok"):
                raise CampaignError("manifest 校验未通过，拒绝恢复")
            if redteam_plan_path:
                if camp.spec.profile != "redteam-lab":
                    raise CampaignError("--redteam-plan 只能用于 profile=redteam-lab 案件")
                redteam_plan = redteammod.load_plan(redteam_plan_path)
                if camp.spec.data_nature != "synthetic_lab":
                    raise CampaignError("--redteam-plan 需要 synthetic_lab campaign scope")
                redteammod.validate_plan_targets(redteam_plan, list(camp.spec.targets))
                lab_plan = None
            elif lab_plan_path:
                if camp.spec.profile != "local-lab":
                    raise CampaignError("--lab-plan 只能用于 profile=local-lab 案件")
                lab_plan = labmod.load_lab_plan(lab_plan_path)
            else:
                # 案件目录只保存脱敏计划，不能拿它恢复请求凭据。需要继续 lab-post
                # 时必须重新提供原始 plan；没有脱敏计划的旧案件仍保持 receipt-only。
                embedded = os.path.join(root, "evidence", "lab-plan.json")
                embedded_red = os.path.join(root, "evidence", "redteam-plan.json")
                lab_post_open = _stage_status(camp, "lab-post") not in ("completed", "skipped")
                if (camp.spec.profile == "local-lab" and camp.resume_stage()
                        and lab_post_open
                        and (_events_have_kind(root, "lab_plan_pending")
                             or (os.path.isfile(embedded) and not os.path.islink(embedded)))):
                    raise CampaignError(
                        "恢复靶场案件需要重新提供 --lab-plan 原文件；案件内只保存脱敏副本")
                if (camp.spec.profile == "redteam-lab" and camp.resume_stage()
                        and lab_post_open
                        and (_events_have_kind(root, "redteam_plan_pending")
                             or (os.path.isfile(embedded_red) and not os.path.islink(embedded_red)))):
                    raise CampaignError(
                        "恢复 redteam 案件需要重新提供 --redteam-plan 原文件；案件内只保存脱敏副本")
                lab_plan = None
            if lab_plan is not None:
                labmod.validate_plan_targets(lab_plan, list(camp.spec.targets))
            observed_bundle = (observedmod.load_bundle(observed_bundle_path)
                               if observed_bundle_path else None)
            if observed_bundle is not None:
                if camp.spec.data_nature not in (observedmod.DATA_NATURE, "mixed"):
                    raise CampaignError("--observed-bundle 只能恢复 observed_target/mixed 案件")
                if set(observed_bundle.get("targets") or []) - set(camp.spec.targets):
                    raise CampaignError("observed bundle 目标超出恢复案件 scope")
            runner = attach_pipeline(CampaignRunner(
                ctx, camp.spec, campaign_dir=root, mode=mode,
                timeout=timeout, parallel=parallel,
                lab_plan=lab_plan, redteam_plan=redteam_plan,
                observed_bundle=observed_bundle, progress=progress))
            result = runner.run(resume=True)
        else:
            if observed_bundle_path:
                observed_bundle = observedmod.load_bundle(observed_bundle_path)
                profile = str(getattr(args, "profile", "") or "default")
                if profile == "local-lab":
                    raise CampaignError("--observed-bundle 使用 observed_target，不与 local-lab 混用")
                budget_seconds = getattr(args, "campaign_budget_seconds", None)
                budget = {"wall_seconds": budget_seconds} if budget_seconds is not None else None
                spec = CampaignSpec.from_targets(
                    observed_bundle["targets"], profile=profile,
                    budget=budget, data_nature=observedmod.DATA_NATURE)
                stats = dict(observed_bundle.get("stats") or {})
                scope_source = {
                    "schema": observedmod.SCHEMA_BUNDLE,
                    "path": observed_bundle.get("path"),
                    "archive_sha256": observed_bundle.get("archive_sha256"),
                    "data_nature": observedmod.DATA_NATURE,
                    "members": int(stats.get("members") or 0),
                    "files": int(stats.get("files") or 0),
                    "targets": int(stats.get("targets") or 0),
                    "findings": int(stats.get("findings") or 0),
                    "converted": False,
                }
            else:
                observed_bundle = None
                spec, scope_source = build_campaign_input(args)
            lab_plan = None
            redteam_plan = None
            if lab_plan_path:
                if spec.profile != "local-lab":
                    raise CampaignError("--lab-plan 需要显式 --profile local-lab")
                lab_plan = labmod.load_lab_plan(lab_plan_path)
                if spec.data_nature != "synthetic_lab":
                    raise CampaignError("--lab-plan 需要 synthetic_lab campaign scope")
                labmod.validate_plan_targets(lab_plan, list(spec.targets))
            if redteam_plan_path:
                if spec.profile != "redteam-lab":
                    raise CampaignError("--redteam-plan 需要显式 --profile redteam-lab")
                redteam_plan = redteammod.load_plan(redteam_plan_path)
                if spec.data_nature != "synthetic_lab":
                    raise CampaignError("--redteam-plan 需要 synthetic_lab campaign scope")
                redteammod.validate_plan_targets(redteam_plan, list(spec.targets))
            if spec.profile == "redteam-lab" and redteam_plan is None:
                raise CampaignError("profile=redteam-lab 需要 --redteam-plan 已签计划")
            if spec.profile == "redteam-lab" and lab_plan is not None:
                raise CampaignError("profile=redteam-lab 不与 --lab-plan 混用")
            runner = attach_pipeline(CampaignRunner(
                ctx, spec, mode=mode, timeout=timeout, parallel=parallel,
                scope_source=scope_source, lab_plan=lab_plan,
                redteam_plan=redteam_plan, observed_bundle=observed_bundle,
                progress=progress))
            result = runner.run(resume=False)
    except (CampaignError, sc.ScanError) as exc:
        progress.close()
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    except BaseException:
        progress.close()
        raise
    progress.close()

    state = result.get("state") or {}
    print(f"空境 · Kara 案件：{result.get('campaign_dir') or ''}")
    stages = " / ".join(f"{s.get('stage')}={s.get('status')}"
                        for s in state.get("stages") or [])
    if stages:
        print(f"  阶段　{stages}")
    if state.get("stop_reason"):
        print(f"  停止　{state.get('stop_reason')}")
    fc = result.get("finding_counts") or {}
    pc = result.get("path_counts") or {}
    print(f"  计数　findings total {fc.get('total', 0)} · verified {fc.get('verified', 0)}"
          f" · refuted {fc.get('refuted', 0)} · uncertain {fc.get('uncertain', 0)}"
          f" · blocked {fc.get('blocked', 0)} · error {fc.get('error', 0)}"
          f" · interrupted {fc.get('interrupted', 0)}")
    print(f"  路径　confirmed {pc.get('confirmed_paths', 0)} · inferred "
          f"{pc.get('inferred_paths', 0)} · dead_ends {pc.get('dead_ends', 0)}")
    if result.get("report_path"):
        print(f"  报告　{result['report_path']}")
    return _exit_code(state)
