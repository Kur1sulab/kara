"""Campaign 案件状态与证据 manifest（Task 1：本地合同 + 原子状态核心）。

设计依据：docs/superpowers/specs/2026-12-22-kara-campaign-orchestration-design.md

产品边界
    * 只做本地案件状态与证据完整性：不执行远程命令、不发起任何网络请求、
      不实现 C2/后渗透执行器；纯标准库。
    * 案件目录布局：scope.json / state.json / events.jsonl / raw/ /
      evidence/manifest.json / findings.json / attack-paths.json / receipts/。

完整性铁律
    1. 所有 JSON 写入走同目录临时文件 + flush + fsync + os.replace；
       替换失败时旧文件原样保留，临时文件清理掉（见 _atomic_write）。
    2. 符号链接、硬链接别名（nlink > 1）、越界路径一律 fail-closed：
       读和写都拦，不静默跟随。
    3. data_nature 必须显式声明；缺省是 synthetic_lab，绝不默认真实。
    4. events.jsonl 只追加：序号连续、id 唯一；重复事件 / 坏 JSON 直接拒。
    5. 阶段只能向前走：不能倒退、不能跳过未完成阶段、完成态不能再离开。
    6. state 与 events 成对推进：事件写入失败回滚 state 字节与内存态；load 回放
       stage 事件核对 state，不一致视为损坏。
    7. 过期 Campaign 实例在迁移前 fail-closed；写操作经案件锁（flock）串行化。
"""

from __future__ import annotations

import copy
import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import stat
import tempfile
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA_CAMPAIGN = "kara.campaign/v1"
SCHEMA_SCOPE = "kara.scope/v1"
SCHEMA_MANIFEST = "kara.evidence-manifest/v1"
SCHEMA_FINDINGS = "kara.findings/v1"
SCHEMA_ATTACK_PATHS = "kara.attack-paths/v1"

STAGES = ("intake", "recon", "validate", "graph", "lab-post", "report")
STAGE_STATUSES = ("pending", "running", "completed", "skipped", "blocked", "error", "stopped")
DONE_STATUSES = ("completed", "skipped")
STOP_STATUSES = ("blocked", "error", "stopped")
PROFILES = ("default", "local-lab", "redteam-lab")
DATA_NATURES = ("synthetic_lab", "observed_target", "real_target", "mixed")
DEFAULT_BUDGET = {"wall_seconds": 600}

STATE_FIELDS = ("schema", "campaign_id", "profile", "data_nature", "targets", "budget",
                "stage", "status", "stop_reason", "created_at", "updated_at")
SCOPE_FIELDS = ("schema", "campaign_id", "profile", "data_nature", "targets", "budget",
                "created_at")
MANIFEST_ITEM_FIELDS = ("path", "size", "sha256", "source", "observed_at", "data_nature")

# 案件元数据文件：既不能当证据登记（输入 alias），也不能被覆盖写（输出 alias）。
PROTECTED_FILES = (
    "scope.json",
    "state.json",
    "events.jsonl",
    "findings.json",
    "attack-paths.json",
    "report.md",
    "evidence/manifest.json",
    ".campaign.lock",
)

_RESERVED_EVENT_ID = re.compile(r"evt-\d{6,}")

# 阶段状态机（只允许表里的迁移；completed / skipped 是终态）
_ALLOWED_STATUS = {
    "pending": {"running", "completed", "skipped", "blocked", "error", "stopped"},
    "running": {"running", "completed", "blocked", "error", "stopped"},
    "blocked": {"running"},
    "error": {"running"},
    "stopped": {"running"},
    "completed": set(),
    "skipped": set(),
}


class CampaignError(ValueError):
    """领域失败：非法输入、非法迁移、完整性被破坏（区别于 OSError 写盘失败）。"""


# ------------------------------------------------------------------ 基础工具


def _now() -> str:
    return (datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds").replace("+00:00", "Z"))


def _dumps(obj: Any) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True,
                       allow_nan=False) + "\n").encode("utf-8")


def _fsync_dir(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _atomic_write(path: str, data: bytes) -> None:
    """同目录临时文件 + fsync + 原子替换。

    目标若是指向别处的符号链接、或硬链接别名（nlink > 1），直接拒绝——
    否则一次替换就会把输入证据静默改掉。替换失败时旧文件保持原样，
    临时文件在 finally 里清掉。
    """
    path = os.path.abspath(path)
    parent = os.path.dirname(path)
    if os.path.islink(parent):
        raise CampaignError(f"拒绝写入符号链接目录：{parent}")
    if os.path.islink(path):
        raise CampaignError(f"拒绝写入符号链接：{path}")
    if os.path.exists(path):
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise CampaignError(f"拒绝写入非普通文件：{path}")
        if st.st_nlink > 1:
            raise CampaignError(f"拒绝写入硬链接别名：{path}")
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        tmp = ""
        _fsync_dir(parent)
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _read_bytes(path: str) -> bytes:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise CampaignError(f"文件不存在：{path}")
    except OSError as exc:
        raise CampaignError(f"读取失败：{path}（{exc}）")
    if stat.S_ISLNK(st.st_mode):
        raise CampaignError(f"拒绝读取符号链接：{path}")
    if not stat.S_ISREG(st.st_mode):
        raise CampaignError(f"不是普通文件：{path}")
    if st.st_nlink > 1:
        raise CampaignError(f"拒绝读取硬链接别名：{path}")
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise CampaignError(f"读取失败：{path}（{exc}）")


def _decode_json(raw: bytes, path: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CampaignError(f"JSON 损坏：{os.path.basename(path)}（{exc}）")


def _read_json(path: str) -> Any:
    return _decode_json(_read_bytes(path), path)


def _hash_file(path: str) -> Tuple[int, str]:
    """读文件现算 (size, sha256)。O_NOFOLLOW + fstat 双查别名。"""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise CampaignError(f"打开失败：{path}（{exc}）")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CampaignError(f"不是普通文件：{path}")
        if st.st_nlink > 1:
            raise CampaignError(f"硬链接别名（hardlink_alias）：{path}")
        h = hashlib.sha256()
        size = 0
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
        return size, h.hexdigest()
    finally:
        os.close(fd)


def _resolve_inside(root: str, rel: str, *, label: str = "路径") -> str:
    """把 rel（相对或绝对）解析成 root 内的绝对路径；越界或含符号链接即拒。"""
    if not isinstance(rel, str) or not rel.strip() or "\x00" in rel:
        raise CampaignError(f"{label}不合法：{rel!r}")
    root_abs = os.path.abspath(root)
    candidate = rel if os.path.isabs(rel) else os.path.join(root_abs, rel)
    candidate = os.path.normpath(candidate)
    try:
        common = os.path.commonpath([root_abs, candidate])
    except ValueError:
        raise CampaignError(f"{label}越界：{rel}")
    if common != root_abs:
        raise CampaignError(f"{label}越界（不在案件目录内）：{rel}")
    current = root_abs
    for part in os.path.relpath(candidate, root_abs).split(os.sep):
        if part in ("", "."):
            continue
        current = os.path.join(current, part)
        if os.path.islink(current):
            raise CampaignError(f"{label}含符号链接：{rel}")
    return candidate


def _resolve_root(root: str, *, must_exist: bool) -> str:
    if not isinstance(root, str) or not root.strip():
        raise CampaignError("案件目录不能为空")
    root_abs = os.path.abspath(root)
    if os.path.islink(root_abs):
        raise CampaignError(f"案件目录不得是符号链接：{root}")
    if os.path.exists(root_abs):
        if not os.path.isdir(root_abs):
            raise CampaignError(f"案件路径不是目录：{root}")
    elif must_exist:
        raise CampaignError(f"案件目录不存在：{root}")
    return os.path.realpath(root_abs)


_LOCK_STATE = threading.local()


@contextmanager
def _campaign_lock(root: str):
    """案件级写锁（阻塞 flock）；同线程可重入。"""
    root_real = os.path.realpath(root)
    held = getattr(_LOCK_STATE, "held", None)
    if held is None:
        held = set()
        _LOCK_STATE.held = held
    if root_real in held:
        yield
        return
    lock_path = os.path.join(root_real, ".campaign.lock")
    if os.path.islink(lock_path):
        raise CampaignError(f"案件锁文件不得是符号链接：{lock_path}")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise CampaignError(f"打开案件锁文件失败：{exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CampaignError(f"案件锁文件不是普通文件：{lock_path}")
        if st.st_nlink > 1:
            raise CampaignError(f"案件锁文件是硬链接别名：{lock_path}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise CampaignError(f"案件加锁失败：{exc}")
        held.add(root_real)
        try:
            yield
        finally:
            held.discard(root_real)
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(fd)


# ------------------------------------------------------------------ 规范化


def _normalize_targets(targets: Any) -> Tuple[str, ...]:
    if isinstance(targets, str):
        targets = [targets]
    if targets is None or isinstance(targets, (bytes, dict)):
        raise CampaignError("targets 必须是字符串列表")
    try:
        items = list(targets)
    except TypeError:
        raise CampaignError("targets 必须是字符串列表")
    out: List[str] = []
    seen = set()
    for item in items:
        if not isinstance(item, str):
            raise CampaignError(f"target 必须是字符串：{item!r}")
        value = item.strip()
        if not value:
            raise CampaignError("target 不能为空")
        if len(value) > 512:
            raise CampaignError("target 过长（>512）")
        if any(ch.isspace() or ord(ch) < 32 for ch in value):
            raise CampaignError(f"target 不得含空白或控制字符：{item!r}")
        if value not in seen:
            seen.add(value)
            out.append(value)
    if not out:
        raise CampaignError("案件至少要有一个目标")
    return tuple(out)


def _normalize_budget(budget: Any) -> Dict[str, Any]:
    if budget is None:
        return dict(DEFAULT_BUDGET)
    if not isinstance(budget, dict):
        raise CampaignError("budget 必须是对象（键=预算名，值=非负数）")
    out: Dict[str, Any] = {}
    for key, value in budget.items():
        if not isinstance(key, str) or not key.strip():
            raise CampaignError(f"budget 键不合法：{key!r}")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise CampaignError(f"budget[{key}] 必须是数字：{value!r}")
        if not math.isfinite(float(value)) or value < 0:
            raise CampaignError(f"budget[{key}] 必须是非负有限数：{value!r}")
        out[key] = value
    return out


def _check_data_nature(value: Any) -> str:
    if not isinstance(value, str) or value not in DATA_NATURES:
        raise CampaignError(
            f"data_nature 必须显式声明为 {DATA_NATURES} 之一（收到 {value!r}）")
    return value


@dataclass(frozen=True)
class CampaignSpec:
    """规范化后的案件输入（scope）。"""

    targets: Tuple[str, ...]
    profile: str = "default"
    budget: Dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_BUDGET))
    data_nature: str = "synthetic_lab"

    def __post_init__(self) -> None:
        norm_targets = _normalize_targets(self.targets)
        if self.profile not in PROFILES:
            raise CampaignError(f"profile 必须是 {PROFILES} 之一：{self.profile!r}")
        _check_data_nature(self.data_nature)
        norm_budget = _normalize_budget(self.budget)
        object.__setattr__(self, "targets", tuple(norm_targets))
        object.__setattr__(self, "budget", norm_budget)

    @classmethod
    def from_targets(cls, targets: Iterable[str], *, profile: str = "default",
                     budget: Optional[Dict[str, Any]] = None,
                     data_nature: str = "synthetic_lab") -> "CampaignSpec":
        norm_targets = _normalize_targets(targets)
        if profile not in PROFILES:
            raise CampaignError(f"profile 必须是 {PROFILES} 之一：{profile!r}")
        _check_data_nature(data_nature)
        norm_budget = _normalize_budget(budget)
        return cls(targets=norm_targets, profile=profile, budget=norm_budget,
                   data_nature=data_nature)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "targets": list(self.targets),
            "profile": self.profile,
            "budget": copy.deepcopy(self.budget),
            "data_nature": self.data_nature,
        }


# ------------------------------------------------------------------ 事件与状态校验


def _load_events(root: str) -> List[Dict[str, Any]]:
    """读取并校验 events.jsonl：bad JSON / 序号断 / 重复 id 都拒。"""
    path = os.path.join(root, "events.jsonl")
    raw = _read_bytes(path)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CampaignError(f"events.jsonl 不是 UTF-8：{exc}")
    records: List[Dict[str, Any]] = []
    seen_ids = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            raise CampaignError(f"events.jsonl 第 {lineno} 行是空行（文件损坏）")
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CampaignError(f"events.jsonl 第 {lineno} 行 JSON 损坏：{exc}")
        if not isinstance(rec, dict):
            raise CampaignError(f"events.jsonl 第 {lineno} 行不是对象")
        expected_seq = len(records) + 1
        if rec.get("seq") != expected_seq:
            raise CampaignError(
                f"events.jsonl 第 {lineno} 行序号非法（期望 {expected_seq}，收到 {rec.get('seq')!r}）："
                "重复或断号")
        eid = rec.get("id")
        if not isinstance(eid, str) or not eid.strip():
            raise CampaignError(f"events.jsonl 第 {lineno} 行缺事件 id")
        if eid in seen_ids:
            raise CampaignError(f"events.jsonl 重复事件 id：{eid}")
        if _RESERVED_EVENT_ID.fullmatch(eid) and eid != f"evt-{expected_seq:06d}":
            raise CampaignError(
                f"events.jsonl 第 {lineno} 行事件 id 占用保留格式 evt-XXXXXX：{eid}")
        seen_ids.add(eid)
        kind = rec.get("kind")
        if not isinstance(kind, str) or not kind.strip():
            raise CampaignError(f"events.jsonl 第 {lineno} 行缺 kind")
        if not isinstance(rec.get("payload"), dict):
            raise CampaignError(f"events.jsonl 第 {lineno} 行 payload 必须是对象")
        records.append(rec)
    return records


def _validate_state(state: Any) -> None:
    if not isinstance(state, dict):
        raise CampaignError("state.json 必须是对象")
    if state.get("schema") != SCHEMA_CAMPAIGN:
        raise CampaignError(f"state.json schema 不符：{state.get('schema')!r}")
    for key in STATE_FIELDS:
        if key not in state:
            raise CampaignError(f"state.json 缺字段：{key}")
    if not isinstance(state["campaign_id"], str) or not state["campaign_id"].strip():
        raise CampaignError("state.json campaign_id 非法")
    if state["profile"] not in PROFILES:
        raise CampaignError(f"state.json profile 非法：{state['profile']!r}")
    _check_data_nature(state["data_nature"])
    if list(_normalize_targets(state["targets"])) != state["targets"]:
        raise CampaignError("state.json targets 未规范化（重复/空白）")
    _normalize_budget(state["budget"])
    if state["stage"] not in STAGES:
        raise CampaignError(f"state.json stage 非法：{state['stage']!r}")
    if state["status"] not in STAGE_STATUSES:
        raise CampaignError(f"state.json status 非法：{state['status']!r}")
    if not isinstance(state["stop_reason"], str):
        raise CampaignError("state.json stop_reason 必须是字符串")
    for key in ("created_at", "updated_at"):
        if not isinstance(state[key], str) or not state[key].strip():
            raise CampaignError(f"state.json {key} 非法")
    stages = state.get("stages")
    if not isinstance(stages, list):
        raise CampaignError("state.json stages 必须是数组")
    names = [s.get("stage") if isinstance(s, dict) else None for s in stages]
    if names != list(STAGES):
        raise CampaignError("state.json stages 与阶段表不一致")
    for rec in stages:
        if rec.get("status") not in STAGE_STATUSES:
            raise CampaignError(f"state.json 阶段 {rec.get('stage')} 状态非法：{rec.get('status')!r}")
        if not isinstance(rec.get("reason"), str):
            raise CampaignError(f"state.json 阶段 {rec.get('stage')} reason 必须是字符串")
        if not isinstance(rec.get("metrics"), dict):
            raise CampaignError(f"state.json 阶段 {rec.get('stage')} metrics 必须是对象")
        if "updated_at" in rec and not isinstance(rec["updated_at"], str):
            raise CampaignError(
                f"state.json 阶段 {rec.get('stage')} updated_at 必须是字符串")
        if rec["status"] in STOP_STATUSES and not rec["reason"].strip():
            raise CampaignError(
                f"state.json 阶段 {rec['stage']} 状态为 {rec['status']} 但 reason 为空")

    stage_idx = STAGES.index(state["stage"])
    for i, rec in enumerate(stages):
        status = rec["status"]
        if i < stage_idx:
            if status not in DONE_STATUSES:
                raise CampaignError(
                    f"state.json 不变量破坏：阶段 {rec['stage']} 在 {state['stage']} 之前"
                    f"但状态为 {status}")
        elif i == stage_idx:
            if status != state["status"]:
                raise CampaignError(
                    "state.json 不变量破坏：state.status 与当前阶段状态不一致")
        else:
            if status != "pending":
                raise CampaignError(
                    f"state.json 不变量破坏：后续阶段 {rec['stage']} 状态必须为 pending")
    if state["status"] in STOP_STATUSES:
        if not state["stop_reason"].strip():
            raise CampaignError(
                f"state.json 状态为 {state['status']} 但 stop_reason 为空")
        if state["stop_reason"] != stages[stage_idx]["reason"]:
            raise CampaignError("state.json stop_reason 与当前阶段 reason 不一致")
    elif state["stop_reason"] != "":
        raise CampaignError("state.json 非停止状态不得有 stop_reason")


_STAGE_EVENT_KEYS = ("stage", "status", "reason", "metrics")


def _check_state_events(state: Dict[str, Any], records: List[Dict[str, Any]]) -> None:
    """state.json 与 events.jsonl 的 stage 事件必须能逐阶段回放一致。"""
    replay: Dict[str, Dict[str, Any]] = {
        name: {"status": "pending", "reason": "", "metrics": {}}
        for name in STAGES
    }
    last_stage_event: Optional[Tuple[str, str]] = None
    for rec in records:
        if rec.get("kind") != "stage":
            continue
        payload = rec.get("payload")
        if not isinstance(payload, dict):
            raise CampaignError("events.jsonl 的 stage 事件 payload 必须是对象")
        for key in _STAGE_EVENT_KEYS:
            if key not in payload:
                raise CampaignError(f"events.jsonl 的 stage 事件缺字段：{key}")
        stage = payload["stage"]
        status = payload["status"]
        reason = payload["reason"]
        metrics = payload["metrics"]
        if stage not in STAGES:
            raise CampaignError(f"events.jsonl 的 stage 事件阶段非法：{stage!r}")
        if status not in STAGE_STATUSES:
            raise CampaignError(f"events.jsonl 的 stage 事件状态非法：{status!r}")
        if not isinstance(reason, str):
            raise CampaignError("events.jsonl 的 stage 事件 reason 必须是字符串")
        if not isinstance(metrics, dict):
            raise CampaignError("events.jsonl 的 stage 事件 metrics 必须是对象")
        replay[stage] = {"status": status, "reason": reason, "metrics": metrics}
        last_stage_event = (stage, status)
    for rec in state["stages"]:
        expected = replay[rec["stage"]]
        if (rec["status"] != expected["status"]
                or rec["reason"] != expected["reason"]
                or rec["metrics"] != expected["metrics"]):
            raise CampaignError(
                f"state.json 与 events.jsonl 不一致（阶段 {rec['stage']}）")
    if last_stage_event is None:
        if state["stage"] != STAGES[0] or state["status"] != "pending":
            raise CampaignError("state.json 有阶段进展但 events.jsonl 没有 stage 事件")
    elif (state["stage"], state["status"]) != last_stage_event:
        raise CampaignError(
            "state.json 当前阶段与 events.jsonl 最后一条 stage 事件不一致")


def _validate_scope(scope: Any, state: Dict[str, Any]) -> None:
    if not isinstance(scope, dict):
        raise CampaignError("scope.json 必须是对象")
    if scope.get("schema") != SCHEMA_SCOPE:
        raise CampaignError(f"scope.json schema 不符：{scope.get('schema')!r}")
    for key in SCOPE_FIELDS:
        if key not in scope:
            raise CampaignError(f"scope.json 缺字段：{key}")
    if scope.get("campaign_id") != state.get("campaign_id"):
        raise CampaignError("scope.json 与 state.json 的 campaign_id 不一致")
    if scope.get("profile") != state.get("profile"):
        raise CampaignError("scope.json 与 state.json 的 profile 不一致")
    if scope.get("data_nature") != state.get("data_nature"):
        raise CampaignError("scope.json 与 state.json 的 data_nature 不一致")
    if scope.get("targets") != state.get("targets"):
        raise CampaignError("scope.json 与 state.json 的 targets 不一致")
    if scope.get("budget") != state.get("budget"):
        raise CampaignError("scope.json 与 state.json 的 budget 不一致")


# ------------------------------------------------------------------ 证据 manifest


def _validate_manifest_rel(rel: Any) -> str:
    """manifest 条目路径必须是规范化的案件内相对 POSIX 路径。"""
    if not isinstance(rel, str) or not rel.strip() or rel != rel.strip():
        raise CampaignError(f"manifest 条目 path 非法：{rel!r}")
    if "\x00" in rel or "\\" in rel:
        raise CampaignError(f"manifest 条目 path 含非法字符：{rel!r}")
    if os.path.isabs(rel) or rel.startswith("/"):
        raise CampaignError(f"manifest 条目 path 必须是相对路径：{rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise CampaignError(f"manifest 条目 path 未规范化或越界：{rel!r}")
    if os.path.normpath(rel).replace(os.sep, "/") != rel:
        raise CampaignError(f"manifest 条目 path 未规范化：{rel!r}")
    return rel


def _check_manifest_inside(root: str, rel: str) -> None:
    """词法层越界检查 + 父目录 symlink 检查；末级符号链接留给 verify/add 判定。"""
    root_abs = os.path.abspath(root)
    candidate = os.path.normpath(os.path.join(root_abs, rel))
    try:
        common = os.path.commonpath([root_abs, candidate])
    except ValueError:
        raise CampaignError(f"manifest 条目 path 越界：{rel!r}")
    if common != root_abs or candidate == root_abs:
        raise CampaignError(f"manifest 条目 path 越界：{rel!r}")
    current = root_abs
    for part in rel.split("/")[:-1]:
        current = os.path.join(current, part)
        if os.path.islink(current):
            raise CampaignError(f"manifest 条目 path 含符号链接目录：{rel!r}")


class EvidenceManifest:
    """evidence/manifest.json：path,size,sha256,source,observed_at,data_nature。"""

    def __init__(self, root: str, expected_data_nature: Optional[str] = None):
        self.root = _resolve_root(root, must_exist=True)
        if expected_data_nature is not None:
            _check_data_nature(expected_data_nature)
        self.expected_data_nature = expected_data_nature
        self.path = os.path.join(self.root, "evidence", "manifest.json")
        self._doc: Optional[Dict[str, Any]] = None

    # ---------------------------------------------------------- 内部

    def _load(self) -> Dict[str, Any]:
        evidence_dir = os.path.join(self.root, "evidence")
        if os.path.islink(evidence_dir):
            raise CampaignError("evidence 目录不得是符号链接")
        if not os.path.isdir(evidence_dir):
            raise CampaignError("evidence 目录不存在或不是目录")
        doc = _read_json(self.path)
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_MANIFEST:
            raise CampaignError("evidence/manifest.json schema 不符")
        items = doc.get("items")
        if not isinstance(items, list):
            raise CampaignError("evidence/manifest.json items 必须是数组")
        seen = set()
        for item in items:
            if not isinstance(item, dict):
                raise CampaignError("manifest 条目必须是对象")
            for key in MANIFEST_ITEM_FIELDS:
                if key not in item:
                    raise CampaignError(f"manifest 条目缺字段：{key}")
            rel = item["path"]
            if not isinstance(rel, str) or not rel.strip():
                raise CampaignError("manifest 条目 path 非法")
            _validate_manifest_rel(rel)
            if rel in PROTECTED_FILES:
                raise CampaignError(f"manifest 条目不得指向案件元数据文件：{rel}")
            _check_manifest_inside(self.root, rel)
            if rel in seen:
                raise CampaignError(f"manifest 有重复路径：{rel}")
            seen.add(rel)
            size = item["size"]
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise CampaignError(f"manifest 条目 size 非法：{size!r}")
            digest = item["sha256"]
            if (not isinstance(digest, str) or len(digest) != 64
                    or any(c not in "0123456789abcdef" for c in digest)):
                raise CampaignError(f"manifest 条目 sha256 非法：{digest!r}")
            for key in ("source", "observed_at"):
                if not isinstance(item[key], str) or not item[key].strip():
                    raise CampaignError(f"manifest 条目 {key} 不能为空")
            _check_data_nature(item["data_nature"])
            if (self.expected_data_nature is not None
                    and item["data_nature"] != self.expected_data_nature):
                raise CampaignError(
                    f"manifest 条目 data_nature 与案件不一致：{rel}"
                    f"（{item['data_nature']!r} != {self.expected_data_nature!r}）")
        self._doc = doc
        return doc

    def _write_items(self, items: List[Dict[str, Any]]) -> None:
        evidence_dir = os.path.join(self.root, "evidence")
        if os.path.islink(evidence_dir):
            raise CampaignError("evidence 目录不得是符号链接")
        if not os.path.isdir(evidence_dir):
            raise CampaignError("evidence 目录不存在或不是目录")
        doc = {"schema": SCHEMA_MANIFEST, "items": items}
        _atomic_write(self.path, _dumps(doc))
        self._doc = doc

    # ---------------------------------------------------------- 对外

    def add(self, path: str, *, source: str, observed_at: str,
            data_nature: str) -> Dict[str, Any]:
        """登记一份案件内证据文件（现算 size + sha256）。

        source / observed_at / data_nature 都必须显式给出；data_nature 缺省值
        这里刻意不设，避免把真实数据默认为 lab 或反过来。
        """
        if not isinstance(source, str) or not source.strip():
            raise CampaignError("source 必须显式声明且非空")
        if not isinstance(observed_at, str) or not observed_at.strip():
            raise CampaignError("observed_at 必须显式声明且非空")
        _check_data_nature(data_nature)
        if (self.expected_data_nature is not None
                and data_nature != self.expected_data_nature):
            raise CampaignError(
                f"证据 data_nature 与案件不一致：{data_nature!r}"
                f" != {self.expected_data_nature!r}")
        with _campaign_lock(self.root):
            doc = self._load()
            resolved = _resolve_inside(self.root, path, label="证据路径")
            rel = os.path.relpath(resolved, self.root).replace(os.sep, "/")
            if rel in PROTECTED_FILES:
                raise CampaignError(f"证据路径不得指向案件元数据文件：{rel}")
            try:
                st = os.lstat(resolved)
            except FileNotFoundError:
                raise CampaignError(f"证据文件不存在：{path}")
            if stat.S_ISLNK(st.st_mode):
                raise CampaignError(f"证据路径是符号链接：{rel}")
            if not stat.S_ISREG(st.st_mode):
                raise CampaignError(f"证据不是普通文件：{rel}")
            if st.st_nlink > 1:
                raise CampaignError(f"证据文件是硬链接别名（hardlink_alias）：{rel}")
            for prot in PROTECTED_FILES:
                prot_path = os.path.join(self.root, *prot.split("/"))
                try:
                    if os.path.exists(prot_path) and os.path.samefile(resolved, prot_path):
                        raise CampaignError(
                            f"证据路径与案件元数据别名（alias）：{rel} -> {prot}")
                except OSError:
                    continue
            size, digest = _hash_file(resolved)
            record = {
                "path": rel,
                "size": size,
                "sha256": digest,
                "source": source.strip(),
                "observed_at": observed_at.strip(),
                "data_nature": data_nature,
            }
            items = list(doc["items"])
            for existing in items:
                if existing["path"] == rel:
                    if all(existing.get(k) == record[k] for k in MANIFEST_ITEM_FIELDS):
                        return dict(existing)
                    raise CampaignError(f"证据路径已登记且内容或元数据冲突：{rel}")
            items.append(record)
            self._write_items(items)
            return dict(record)

    def verify(self) -> Dict[str, Any]:
        """逐条回读校验：缺失 / 哈希不符 / 符号链接 / 硬链接别名 / 越界都算失败。"""
        doc = self._load()
        results: List[Dict[str, Any]] = []
        errors: List[Dict[str, str]] = []
        verified = 0
        natures = set()
        for item in doc["items"]:
            rel = item["path"]
            natures.add(item["data_nature"])
            entry: Dict[str, Any] = {
                "path": rel,
                "ok": False,
                "reason": "",
                "expected_sha256": item["sha256"],
                "actual_sha256": "",
                "expected_size": item["size"],
                "actual_size": None,
                "source": item["source"],
                "observed_at": item["observed_at"],
                "data_nature": item["data_nature"],
            }
            try:
                if rel in PROTECTED_FILES:
                    raise CampaignError(f"证据路径指向案件元数据文件：{rel}")
                resolved = _resolve_inside(self.root, rel, label="证据路径")
                try:
                    st = os.lstat(resolved)
                except FileNotFoundError:
                    raise CampaignError("missing")
                if stat.S_ISLNK(st.st_mode):
                    raise CampaignError(f"证据路径是符号链接：{rel}")
                if not stat.S_ISREG(st.st_mode):
                    raise CampaignError(f"证据不是普通文件：{rel}")
                if st.st_nlink > 1:
                    raise CampaignError(f"硬链接别名（hardlink_alias）：{rel}")
                size, digest = _hash_file(resolved)
                entry["actual_size"] = size
                entry["actual_sha256"] = digest
                if digest != item["sha256"]:
                    raise CampaignError("sha256_mismatch")
                if size != item["size"]:
                    raise CampaignError("size_mismatch")
                entry["ok"] = True
                verified += 1
            except CampaignError as exc:
                entry["reason"] = str(exc)
            except OSError as exc:
                entry["reason"] = f"os_error: {exc}"
            if not entry["ok"]:
                errors.append({"path": rel, "reason": entry["reason"]})
            results.append(entry)
        return {
            "ok": not errors,
            "schema": SCHEMA_MANIFEST,
            "manifest_path": "evidence/manifest.json",
            "checked": len(doc["items"]),
            "verified_count": verified,
            "failed_count": len(errors),
            "errors": errors,
            "data_natures": sorted(natures),
            "items": results,
        }


# ------------------------------------------------------------------ Campaign


class Campaign:
    """一个本地案件目录：state.json + scope.json + events.jsonl + manifest。"""

    def __init__(self, root: str, state: Dict[str, Any], spec: CampaignSpec,
                 manifest: EvidenceManifest):
        self.root = root
        self.state = state
        self.spec = spec
        self.manifest = manifest

    # ---------------------------------------------------------- 创建 / 加载

    @classmethod
    def create(cls, root: str, spec: CampaignSpec) -> "Campaign":
        if not isinstance(spec, CampaignSpec):
            raise CampaignError("Campaign.create 需要 CampaignSpec")
        spec = CampaignSpec.from_targets(
            spec.targets, profile=spec.profile, budget=copy.deepcopy(spec.budget),
            data_nature=spec.data_nature)
        root_real = _resolve_root(root, must_exist=False)
        if os.path.exists(root_real):
            if os.listdir(root_real):
                raise CampaignError(f"案件目录非空，拒绝覆盖：{root}")
        os.makedirs(root_real, mode=0o700, exist_ok=True)
        for sub in ("raw", "evidence", "receipts"):
            sub_path = os.path.join(root_real, sub)
            if os.path.islink(sub_path):
                raise CampaignError(f"案件子目录不得是符号链接：{sub}")
            os.makedirs(sub_path, mode=0o700, exist_ok=True)

        now = _now()
        campaign_id = ("camp-"
                       + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                       + "-" + secrets.token_hex(4))
        scope = {
            "schema": SCHEMA_SCOPE,
            "campaign_id": campaign_id,
            "profile": spec.profile,
            "data_nature": spec.data_nature,
            "targets": list(spec.targets),
            "budget": copy.deepcopy(spec.budget),
            "created_at": now,
        }
        stages = [
            {"stage": name, "status": "pending", "reason": "", "metrics": {},
             "updated_at": ""}
            for name in STAGES
        ]
        state = {
            "schema": SCHEMA_CAMPAIGN,
            "campaign_id": campaign_id,
            "profile": spec.profile,
            "data_nature": spec.data_nature,
            "targets": list(spec.targets),
            "budget": copy.deepcopy(spec.budget),
            "stage": STAGES[0],
            "status": "pending",
            "stop_reason": "",
            "created_at": now,
            "updated_at": now,
            "stages": stages,
        }
        _atomic_write(os.path.join(root_real, "scope.json"), _dumps(scope))
        _atomic_write(os.path.join(root_real, "state.json"), _dumps(state))
        _atomic_write(os.path.join(root_real, "events.jsonl"), b"")
        _atomic_write(os.path.join(root_real, "findings.json"),
                      _dumps({"schema": SCHEMA_FINDINGS, "findings": []}))
        _atomic_write(os.path.join(root_real, "attack-paths.json"),
                      _dumps({"schema": SCHEMA_ATTACK_PATHS, "confirmed_paths": [],
                              "inferred_paths": [], "dead_ends": []}))
        manifest = EvidenceManifest(root_real, expected_data_nature=spec.data_nature)
        manifest._write_items([])
        return cls.load(root_real)

    @classmethod
    def load(cls, root: str) -> "Campaign":
        root_real = _resolve_root(root, must_exist=True)
        state = _read_json(os.path.join(root_real, "state.json"))
        _validate_state(state)
        scope = _read_json(os.path.join(root_real, "scope.json"))
        _validate_scope(scope, state)
        records = _load_events(root_real)   # 坏 JSON / 重复事件在这里就拒
        _check_state_events(state, records)
        spec = CampaignSpec.from_targets(
            state["targets"], profile=state["profile"], budget=state["budget"],
            data_nature=state["data_nature"])
        manifest = EvidenceManifest(root_real,
                                    expected_data_nature=state["data_nature"])
        manifest._load()
        return cls(root_real, state, spec, manifest)

    # ---------------------------------------------------------- 阶段迁移

    def transition(self, stage: str, status: str, *, reason: str = "",
                   metrics: Optional[Dict[str, Any]] = None) -> None:
        if stage not in STAGES:
            raise CampaignError(f"未知阶段：{stage!r}")
        if status not in STAGE_STATUSES:
            raise CampaignError(f"未知阶段状态：{status!r}")
        if not isinstance(reason, str):
            raise CampaignError("reason 必须是字符串")
        if status in STOP_STATUSES and not reason.strip():
            raise CampaignError(f"状态 {status} 必须给出非空 reason")
        if metrics is None:
            metrics = {}
        if not isinstance(metrics, dict):
            raise CampaignError("metrics 必须是对象")
        try:
            json.dumps(metrics, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise CampaignError(f"metrics 不能序列化：{exc}")
        metrics = copy.deepcopy(metrics)

        state_path = os.path.join(self.root, "state.json")
        with _campaign_lock(self.root):
            old_bytes = _read_bytes(state_path)
            disk_state = _decode_json(old_bytes, state_path)
            _validate_state(disk_state)
            if disk_state != self.state:
                raise CampaignError(
                    "stale Campaign 实例：state.json 已在磁盘上变更，请重新 Campaign.load")
            records = _load_events(self.root)
            _check_state_events(disk_state, records)

            state = copy.deepcopy(disk_state)
            idx = STAGES.index(stage)
            cur_idx = STAGES.index(state["stage"])
            if idx < cur_idx:
                raise CampaignError(f"非法倒退：{state['stage']} -> {stage}")
            if idx > cur_idx:
                for prev in state["stages"][:idx]:
                    if prev["status"] not in DONE_STATUSES:
                        raise CampaignError(
                            f"阶段 {prev['stage']} 尚未完成（{prev['status']}），"
                            f"不能跳到 {stage}")
            cur_status = state["stages"][idx]["status"]
            if status not in _ALLOWED_STATUS.get(cur_status, set()):
                raise CampaignError(f"非法状态迁移：{stage} {cur_status} -> {status}")

            now = _now()
            rec = state["stages"][idx]
            rec["status"] = status
            rec["reason"] = reason
            rec["metrics"] = metrics
            rec["updated_at"] = now
            state["stage"] = stage
            state["status"] = status
            state["stop_reason"] = reason if status in STOP_STATUSES else ""
            state["updated_at"] = now
            _validate_state(state)
            _atomic_write(state_path, _dumps(state))
            try:
                self.append_event("stage", {"stage": stage, "status": status,
                                            "reason": reason, "metrics": metrics})
            except BaseException:
                try:
                    _atomic_write(state_path, old_bytes)
                except Exception as restore_exc:
                    raise CampaignError(
                        f"事件写入失败且 state 回滚失败：{restore_exc}") from restore_exc
                self.state = copy.deepcopy(disk_state)
                raise
            self.state = state

    # ---------------------------------------------------------- 事件

    def append_event(self, kind: str, payload: Dict[str, Any]) -> str:
        if not isinstance(kind, str) or not kind.strip():
            raise CampaignError("事件 kind 必须是非空字符串")
        if not isinstance(payload, dict):
            raise CampaignError("事件 payload 必须是对象")
        try:
            json.dumps(payload, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise CampaignError(f"事件 payload 不能序列化：{exc}")
        explicit = None
        for key in ("id", "event_id"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                explicit = value.strip()
                break
        if explicit and _RESERVED_EVENT_ID.fullmatch(explicit):
            raise CampaignError(
                f"事件 id 不得占用保留格式 evt-XXXXXX：{explicit}")
        with _campaign_lock(self.root):
            records = _load_events(self.root)
            existing_ids = {rec["id"] for rec in records}
            if explicit and explicit in existing_ids:
                raise CampaignError(f"重复事件 id：{explicit}")
            seq = len(records) + 1
            event_id = explicit or f"evt-{seq:06d}"
            if event_id in existing_ids:
                raise CampaignError(f"重复事件 id：{event_id}")
            record = {
                "seq": seq,
                "id": event_id,
                "kind": kind.strip(),
                "payload": payload,
                "at": _now(),
            }
            records.append(record)
            data = "".join(
                json.dumps(rec, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
                for rec in records
            ).encode("utf-8")
            _atomic_write(os.path.join(self.root, "events.jsonl"), data)
            return event_id

    # ---------------------------------------------------------- 恢复

    def resume_stage(self) -> Optional[str]:
        """第一个未完成（非 completed/skipped）的阶段；全完成返回 None。"""
        for rec in self.state["stages"]:
            if rec["status"] not in DONE_STATUSES:
                return rec["stage"]
        return None
