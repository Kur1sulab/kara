"""实验室 receipt 边界（Task 3：只读导入经校验的 synthetic_lab receipt bundle）。

设计依据：docs/superpowers/specs/2026-12-22-kara-campaign-orchestration-design.md

产品边界
    * Kara 只读取、校验并展示实验室 receipt：不执行 steps[].command、不启用任何
      远程会话或后渗透动作、不发起网络请求；纯标准库。
    * receipt 内容只作为证据文本保存，不能修改 campaign 的 stage / targets /
      state / scope / events；攻击路径与报告只能通过 receipt_id + data_nature 引用。

canonical JSON 与 bundle_sha256（对外可复刻的定义）
    1. 取解析后的 receipt 对象，去掉**顶层** ``bundle_sha256`` 字段；
    2. 以 UTF-8、键排序、无多余空白序列化：
       ``json.dumps(body, ensure_ascii=False, sort_keys=True,
       separators=(",", ":"), allow_nan=False)``；
    3. 对字节做 SHA-256，十六进制小写摘要即 ``bundle_sha256``；
    4. 文件自身的缩进/换行不参与哈希。

完整性铁律
    1. 必填字段缺一即拒：schema=kara.lab-receipt/v1、data_nature=synthetic_lab、
       source=lab_adapter、bundle_sha256、observed_at、host_alias、session_alias、
       steps[]、evidence[]、executed=false。
    2. 顶层/步骤/证据条目均为封闭字段集：未知字段、语义覆盖字段（targets/stage/
       next_step 等）、可执行提示字段（exec/run/argv/shell 等）一律拒收。
    3. 路径 fail-closed：load 拒符号链接、硬链接别名、非普通文件、坏 JSON、重复键、
       NaN/Infinity；attach 拒目标别名、输入输出别名、元数据文件别名。
    4. 未校验（validate(profile="local-lab") 未通过）的 receipt 不得 attach；
       default profile 拒收且不写任何文件；只有 local-lab 案件可以 attach。
    5. attach 把 receipt 规范副本写进 <campaign>/receipts/<receipt_id>.json，
       并在 receipts/index.json 记一条带 receipt_id/data_nature 的记录；不碰
       state.json / scope.json / events.jsonl / findings.json / attack-paths.json。
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .campaign import (
    Campaign,
    CampaignError,
    PROFILES,
    PROTECTED_FILES,
    _atomic_write,
    _read_json,
)

SCHEMA_RECEIPT = "kara.lab-receipt/v1"
SCHEMA_RECEIPT_INDEX = "kara.receipt-index/v1"
HASH_VERSION = "sha256-canonical-json-v1"

RECEIPT_FIELDS = (
    "schema",
    "data_nature",
    "source",
    "bundle_sha256",
    "observed_at",
    "host_alias",
    "session_alias",
    "steps",
    "evidence",
    "executed",
)

STEP_FIELDS = ("command", "description", "output")
STEP_REQUIRED_FIELDS = ("command",)
EVIDENCE_FIELDS = ("id", "kind", "summary")
EVIDENCE_REQUIRED_FIELDS = ("id", "kind", "summary")

# 顶层/嵌套出现这些键名就视为「把可执行指令伪装成 receipt 字段」。
EXECUTION_HINT_FIELDS = frozenset({
    "exec", "execute", "run", "shell", "argv", "cmd", "cmdline",
    "command_template", "script", "hook", "callback", "on_execute",
    "payload", "listener", "lhost", "rhost", "persistence", "bypass",
})

# 这些键名试图改写案件语义（stage/targets 等），receipt 里出现即拒。
SEMANTIC_OVERRIDE_FIELDS = frozenset({
    "target", "targets", "stage", "next_stage", "next_step", "campaign_stage",
    "stop_reason", "profile", "budget", "hint", "clue", "instruction",
})

RECEIPT_RECORD_FIELDS = (
    "receipt_id",
    "data_nature",
    "source",
    "bundle_sha256",
    "observed_at",
    "host_alias",
    "session_alias",
    "executed",
    "step_count",
    "evidence_count",
    "receipt_path",
    "label",
    "hash_version",
)

RECEIPT_LABEL = "synthetic_lab lab receipt（非真实目标后渗透结果）"
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_TEXT_LEN = 4096
MAX_ALIAS_LEN = 128
RECEIPT_ID_RE = re.compile(r"^rcpt-[0-9a-f]{16}$")
TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class ReceiptError(CampaignError):
    """实验室 receipt 领域失败：坏 schema/哈希/路径/未校验/越权 attach。"""


# ------------------------------------------------------------------ canonical JSON


def canonical_json_bytes(doc: Dict[str, Any]) -> bytes:
    """receipt 的 canonical JSON 字节（不含顶层 bundle_sha256）。"""
    if not isinstance(doc, dict):
        raise ReceiptError("canonical JSON 需要对象")
    body = {k: v for k, v in doc.items() if k != "bundle_sha256"}
    try:
        return json.dumps(body, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ReceiptError(f"receipt 不能规范化序列化：{exc}")


def compute_bundle_sha256(doc: Dict[str, Any]) -> str:
    """按模块 docstring 的 canonical JSON 规则计算 bundle_sha256。"""
    return hashlib.sha256(canonical_json_bytes(doc)).hexdigest()


def _document_bytes(doc: Dict[str, Any]) -> bytes:
    """落盘副本用的规范 JSON（含 bundle_sha256，末尾带换行）。"""
    try:
        return (json.dumps(doc, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ReceiptError(f"receipt 副本不能序列化：{exc}")


# ------------------------------------------------------------------ 安全读取


def _resolve_listing(path: str) -> str:
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise ReceiptError(f"receipt 路径不合法：{path!r}")
    return os.path.abspath(path)


def _read_bundle_bytes(path: str) -> Tuple[str, bytes]:
    """O_NOFOLLOW + fstat 双查：符号链接/硬链接/非普通文件/过大一律拒。"""
    abs_path = _resolve_listing(path)
    try:
        st = os.lstat(abs_path)
    except FileNotFoundError:
        raise ReceiptError(f"receipt 文件不存在：{path}")
    except OSError as exc:
        raise ReceiptError(f"receipt 读取失败：{path}（{exc}）")
    if stat.S_ISLNK(st.st_mode):
        raise ReceiptError(f"拒绝读取符号链接 receipt：{path}")
    if not stat.S_ISREG(st.st_mode):
        raise ReceiptError(f"receipt 不是普通文件：{path}")
    if st.st_nlink > 1:
        raise ReceiptError(f"拒绝读取硬链接别名 receipt（hardlink_alias）：{path}")
    if st.st_size > MAX_BUNDLE_BYTES:
        raise ReceiptError(f"receipt 文件过大（>{MAX_BUNDLE_BYTES} 字节）：{path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(abs_path, flags)
    except OSError as exc:
        raise ReceiptError(f"receipt 打开失败：{path}（{exc}）")
    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            raise ReceiptError(f"receipt 不是普通文件：{path}")
        if st_fd.st_nlink > 1:
            raise ReceiptError(f"拒绝读取硬链接别名 receipt（hardlink_alias）：{path}")
        chunks: List[bytes] = []
        size = 0
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_BUNDLE_BYTES:
                raise ReceiptError(f"receipt 文件过大（>{MAX_BUNDLE_BYTES} 字节）：{path}")
            chunks.append(chunk)
        return abs_path, b"".join(chunks)
    finally:
        os.close(fd)


def _reject_constant(value: str) -> Any:
    raise ReceiptError(f"receipt JSON 含非法常量：{value}")


def _parse_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ReceiptError("receipt JSON 数值必须是有限数")
    return parsed


def _no_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ReceiptError(f"receipt JSON 有重复键：{key}")
        out[key] = value
    return out


def _parse_receipt_json(raw: bytes) -> Dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReceiptError(f"receipt 不是 UTF-8：{exc}")
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicate_keys,
                         parse_constant=_reject_constant, parse_float=_parse_float)
    except ReceiptError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise ReceiptError(f"receipt JSON 损坏：{exc}")
    if not isinstance(doc, dict):
        raise ReceiptError("receipt 顶层必须是 JSON 对象")
    return doc


# ------------------------------------------------------------------ 校验


def _fmt(value: Any) -> str:
    if isinstance(value, str):
        return value
    return repr(value)


def _valid_timestamp(value: str) -> bool:
    if not TIMESTAMP_RE.match(value):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _check_extra_keys(obj: Dict[str, Any], allowed: Tuple[str, ...],
                      prefix: str, errors: List[str]) -> None:
    for key in sorted(set(obj) - set(allowed)):
        errors.append(f"{prefix}unknown_field:{key}")
        low = key.lower()
        if low in EXECUTION_HINT_FIELDS:
            errors.append(f"{prefix}executable_field:{key}")
        if low in SEMANTIC_OVERRIDE_FIELDS:
            errors.append(f"{prefix}semantic_field:{key}")


def _check_text(value: Any) -> bool:
    return (isinstance(value, str) and bool(value.strip()) and "\x00" not in value
            and len(value) <= MAX_TEXT_LEN)


def _check_steps(steps: Any, errors: List[str]) -> None:
    if not isinstance(steps, list):
        errors.append("bad_steps")
        return
    for index, step in enumerate(steps):
        prefix = f"step_{index}_"
        if not isinstance(step, dict):
            errors.append(f"{prefix[:-1]}_not_object")
            continue
        for key in STEP_REQUIRED_FIELDS:
            if key not in step:
                errors.append(f"{prefix}missing_field:{key}")
        _check_extra_keys(step, STEP_FIELDS, prefix, errors)
        if "command" in step and not _check_text(step["command"]):
            errors.append(f"{prefix}bad_command")
        for key in ("description", "output"):
            if key in step and not _check_text(step[key]):
                errors.append(f"{prefix}bad_field:{key}")


def _check_evidence(evidence: Any, errors: List[str]) -> None:
    if not isinstance(evidence, list):
        errors.append("bad_evidence")
        return
    seen_ids: set = set()
    for index, item in enumerate(evidence):
        prefix = f"evidence_{index}_"
        if not isinstance(item, dict):
            errors.append(f"{prefix[:-1]}_not_object")
            continue
        for key in EVIDENCE_REQUIRED_FIELDS:
            if key not in item:
                errors.append(f"{prefix}missing_field:{key}")
        _check_extra_keys(item, EVIDENCE_FIELDS, prefix, errors)
        for key in EVIDENCE_FIELDS:
            if key in item and not _check_text(item[key]):
                errors.append(f"{prefix}bad_field:{key}")
        evidence_id = item.get("id")
        if isinstance(evidence_id, str) and evidence_id.strip():
            if evidence_id in seen_ids:
                errors.append(f"evidence_duplicate_id:{evidence_id}")
            seen_ids.add(evidence_id)


def _validate_document(doc: Dict[str, Any], profile: str) -> Tuple[str, ...]:
    errors: List[str] = []

    for field in RECEIPT_FIELDS:
        if field not in doc:
            errors.append(f"missing_field:{field}")
    _check_extra_keys(doc, RECEIPT_FIELDS, "", errors)

    if "schema" in doc and doc["schema"] != SCHEMA_RECEIPT:
        errors.append(f"bad_schema:{_fmt(doc['schema'])}")
    if "data_nature" in doc and doc["data_nature"] != "synthetic_lab":
        errors.append(f"bad_data_nature:{_fmt(doc['data_nature'])}")
    if "source" in doc and doc["source"] != "lab_adapter":
        errors.append(f"bad_source:{_fmt(doc['source'])}")

    if "bundle_sha256" in doc:
        declared = doc["bundle_sha256"]
        if not isinstance(declared, str) or not HEX64_RE.match(declared):
            errors.append("bad_bundle_sha256")
        elif declared != compute_bundle_sha256(doc):
            errors.append("bundle_sha256_mismatch")

    if "observed_at" in doc:
        value = doc["observed_at"]
        if not isinstance(value, str) or not _valid_timestamp(value.strip()):
            errors.append("bad_observed_at")

    for field in ("host_alias", "session_alias"):
        if field in doc:
            value = doc[field]
            if (not isinstance(value, str) or not value.strip()
                    or len(value) > MAX_ALIAS_LEN
                    or any(ch.isspace() or ord(ch) < 32 for ch in value)):
                errors.append(f"bad_{field}")

    if "steps" in doc:
        _check_steps(doc["steps"], errors)
    if "evidence" in doc:
        _check_evidence(doc["evidence"], errors)

    if "executed" in doc and doc["executed"] is not False:
        errors.append(f"executed_not_false:{_fmt(doc['executed'])}")

    if profile != "local-lab":
        errors.append(f"profile_rejects_lab_receipt:{profile}")

    return tuple(errors)


@dataclass(frozen=True)
class ValidationResult:
    """一次 validate(profile=...) 的完整结论；ok 才允许 attach。"""

    ok: bool
    receipt_id: str
    profile: str
    schema: str
    data_nature: str
    bundle_sha256: str
    declared_bundle_sha256: str
    executed: bool
    errors: Tuple[str, ...] = ()
    hash_version: str = HASH_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "receipt_id": self.receipt_id,
            "profile": self.profile,
            "schema": self.schema,
            "data_nature": self.data_nature,
            "bundle_sha256": self.bundle_sha256,
            "declared_bundle_sha256": self.declared_bundle_sha256,
            "executed": self.executed,
            "hash_version": self.hash_version,
            "errors": list(self.errors),
        }


def _samefile(a: str, b: str) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _lstat_or_none(path: str) -> Optional[os.stat_result]:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _validate_record(record: Any) -> Dict[str, Any]:
    if not isinstance(record, dict):
        raise ReceiptError("receipt 索引条目必须是对象")
    for field in RECEIPT_RECORD_FIELDS:
        if field not in record:
            raise ReceiptError(f"receipt 索引条目缺字段：{field}")
    receipt_id = record["receipt_id"]
    if not isinstance(receipt_id, str) or not RECEIPT_ID_RE.match(receipt_id):
        raise ReceiptError(f"receipt 索引 receipt_id 非法：{receipt_id!r}")
    if record["data_nature"] != "synthetic_lab":
        raise ReceiptError("receipt 索引 data_nature 必须是 synthetic_lab")
    if record["source"] != "lab_adapter":
        raise ReceiptError("receipt 索引 source 必须是 lab_adapter")
    if not isinstance(record["bundle_sha256"], str) or not HEX64_RE.match(record["bundle_sha256"]):
        raise ReceiptError("receipt 索引 bundle_sha256 非法")
    if record["executed"] is not False:
        raise ReceiptError("receipt 索引 executed 必须是 false")
    for field in ("step_count", "evidence_count"):
        value = record[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ReceiptError(f"receipt 索引 {field} 非法：{value!r}")
    if record["receipt_path"] != f"receipts/{receipt_id}.json":
        raise ReceiptError("receipt 索引 receipt_path 非法")
    for field in ("observed_at", "host_alias", "session_alias", "label", "hash_version"):
        if not isinstance(record[field], str) or not record[field].strip():
            raise ReceiptError(f"receipt 索引 {field} 非法")
    return record


# ------------------------------------------------------------------ ReceiptBundle


class ReceiptBundle:
    """一份经 load 读入内存的 receipt 快照；validate 前不得 attach。"""

    def __init__(self, path: str, raw: bytes, doc: Dict[str, Any]):
        self._path = path
        self._raw = raw
        self._doc = doc
        self._validation: Optional[ValidationResult] = None

    # ---------------------------------------------------------- 加载

    @classmethod
    def load(cls, path: str) -> "ReceiptBundle":
        """读取 receipt；路径别名/符号链接/硬链接/坏 JSON 在这里就拒。"""
        abs_path, raw = _read_bundle_bytes(path)
        doc = _parse_receipt_json(raw)
        compute_bundle_sha256(doc)          # 确认可规范化（非法数值/结构直接拒）
        return cls(abs_path, raw, copy.deepcopy(doc))

    # ---------------------------------------------------------- 只读属性

    @property
    def source_path(self) -> str:
        return self._path

    @property
    def raw_bytes(self) -> bytes:
        return self._raw

    @property
    def document(self) -> Dict[str, Any]:
        return copy.deepcopy(self._doc)

    @property
    def computed_sha256(self) -> str:
        return compute_bundle_sha256(self._doc)

    @property
    def declared_sha256(self) -> str:
        declared = self._doc.get("bundle_sha256")
        return declared if isinstance(declared, str) else ""

    @property
    def receipt_id(self) -> str:
        return "rcpt-" + self.computed_sha256[:16]

    @property
    def validation(self) -> Optional[ValidationResult]:
        return self._validation

    # ---------------------------------------------------------- 校验

    def validate(self, *, profile: str) -> ValidationResult:
        """校验契约并把结果记在实例上；只有 ok 且 profile=local-lab 才能 attach。"""
        if profile not in PROFILES:
            raise ReceiptError(f"profile 必须是 {PROFILES} 之一：{profile!r}")
        errors = _validate_document(self._doc, profile)
        computed = compute_bundle_sha256(self._doc)
        schema = self._doc.get("schema")
        schema = schema if isinstance(schema, str) else ""
        data_nature = self._doc.get("data_nature")
        data_nature = data_nature if isinstance(data_nature, str) else ""
        declared = self._doc.get("bundle_sha256")
        declared = declared if isinstance(declared, str) else ""
        result = ValidationResult(
            ok=not errors,
            receipt_id="rcpt-" + computed[:16],
            profile=profile,
            schema=schema,
            data_nature=data_nature,
            bundle_sha256=computed,
            declared_bundle_sha256=declared,
            executed=self._doc.get("executed") is True,
            errors=errors,
        )
        self._validation = result
        return result

    # ---------------------------------------------------------- attach

    def _record(self) -> Dict[str, Any]:
        doc = self._doc
        return {
            "receipt_id": self.receipt_id,
            "data_nature": "synthetic_lab",
            "source": "lab_adapter",
            "bundle_sha256": self.computed_sha256,
            "observed_at": doc["observed_at"],
            "host_alias": doc["host_alias"],
            "session_alias": doc["session_alias"],
            "executed": False,
            "step_count": len(doc["steps"]),
            "evidence_count": len(doc["evidence"]),
            "receipt_path": f"receipts/{self.receipt_id}.json",
            "label": RECEIPT_LABEL,
            "hash_version": HASH_VERSION,
        }

    @staticmethod
    def _load_index(index_path: str) -> List[Dict[str, Any]]:
        if _lstat_or_none(index_path) is None:
            return []
        try:
            doc = _read_json(index_path)
        except CampaignError as exc:
            raise ReceiptError(f"receipt 索引不可读：{exc}") from exc
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_RECEIPT_INDEX:
            raise ReceiptError("receipt 索引 schema 不符")
        items = doc.get("items")
        if not isinstance(items, list):
            raise ReceiptError("receipt 索引 items 必须是数组")
        seen = set()
        out: List[Dict[str, Any]] = []
        for item in items:
            _validate_record(item)
            receipt_id = item["receipt_id"]
            if receipt_id in seen:
                raise ReceiptError(f"receipt 索引重复 receipt_id：{receipt_id}")
            seen.add(receipt_id)
            out.append(copy.deepcopy(item))
        return out

    def attach(self, campaign: Campaign) -> List[Dict[str, Any]]:
        """把已校验的 receipt 以只读副本挂到 local-lab 案件；不改案件状态。"""
        if not isinstance(campaign, Campaign):
            raise ReceiptError("attach 需要 Campaign 实例")
        result = self._validation
        if result is None or not result.ok:
            raise ReceiptError("receipt 未通过校验（先 validate(profile='local-lab')）")
        if result.profile != "local-lab":
            raise ReceiptError("receipt 校验 profile 必须是 local-lab 才能 attach")
        camp_profile = campaign.state.get("profile")
        spec_profile = getattr(campaign.spec, "profile", None)
        if camp_profile != "local-lab" or spec_profile != "local-lab":
            raise ReceiptError(
                f"案件 profile={camp_profile!r} 拒收实验室 receipt；仅 local-lab 允许")

        root = campaign.root
        receipts_dir = os.path.join(root, "receipts")
        if os.path.islink(receipts_dir):
            raise ReceiptError("receipts 目录不得是符号链接")
        if not os.path.isdir(receipts_dir):
            try:
                os.makedirs(receipts_dir, mode=0o700, exist_ok=True)
            except OSError as exc:
                raise ReceiptError(f"receipts 目录不可用：{exc}")

        record = self._record()
        dest_rel = record["receipt_path"]
        dest = os.path.join(root, *dest_rel.split("/"))
        if os.path.abspath(self._path) == os.path.abspath(dest):
            raise ReceiptError(f"receipt 输入输出别名（alias）：{dest_rel}")
        for prot in PROTECTED_FILES:
            prot_path = os.path.join(root, *prot.split("/"))
            if os.path.exists(prot_path) and _samefile(self._path, prot_path):
                raise ReceiptError(f"receipt 与案件元数据文件别名：{prot}")

        # 先读索引并确认记录无冲突，再考虑写任何文件（坏索引不产生半成品）。
        index_path = os.path.join(receipts_dir, "index.json")
        items = self._load_index(index_path)
        existing_record = next(
            (item for item in items if item["receipt_id"] == record["receipt_id"]), None)
        if existing_record is not None and existing_record != record:
            raise ReceiptError(f"receipt 索引记录冲突：{record['receipt_id']}")

        st_dest = _lstat_or_none(dest)
        if st_dest is not None:
            if stat.S_ISLNK(st_dest.st_mode):
                raise ReceiptError(f"receipt 目标不得是符号链接：{dest_rel}")
            if not stat.S_ISREG(st_dest.st_mode):
                raise ReceiptError(f"receipt 目标不是普通文件：{dest_rel}")
            if st_dest.st_nlink > 1:
                raise ReceiptError(f"receipt 目标不得是硬链接别名：{dest_rel}")
            if _samefile(self._path, dest):
                raise ReceiptError(f"receipt 输入输出别名（alias）：{dest_rel}")
            try:
                existing = _read_json(dest)
            except CampaignError as exc:
                raise ReceiptError(f"已有 receipt 副本不可读：{exc}") from exc
            if (not isinstance(existing, dict)
                    or compute_bundle_sha256(existing) != result.bundle_sha256):
                raise ReceiptError(f"receipt 目标已存在且内容冲突：{dest_rel}")
        else:
            try:
                _atomic_write(dest, _document_bytes(self._doc))
            except CampaignError as exc:
                raise ReceiptError(str(exc)) from exc
            try:
                written = _read_json(dest)
            except CampaignError as exc:
                raise ReceiptError(f"receipt 副本写入后不可读：{exc}") from exc
            if (not isinstance(written, dict)
                    or compute_bundle_sha256(written) != result.bundle_sha256):
                raise ReceiptError(f"receipt 副本写入后哈希不符：{dest_rel}")

        if existing_record is None:
            items.append(record)
            payload = _document_bytes({
                "schema": SCHEMA_RECEIPT_INDEX,
                "items": items,
            })
            try:
                _atomic_write(index_path, payload)
            except CampaignError as exc:
                raise ReceiptError(str(exc)) from exc
        return [copy.deepcopy(item) for item in items]


# ------------------------------------------------------------------ 报告引用


def report_references(records: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """把 attach 记录投影成报告引用：必须带 receipt_id + data_nature=synthetic_lab。"""
    refs: List[Dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            raise ReceiptError("receipt 记录必须是对象")
        for field in ("receipt_id", "data_nature", "source", "bundle_sha256",
                      "executed", "label"):
            if field not in record:
                raise ReceiptError(f"receipt 记录缺字段：{field}")
        if not isinstance(record["receipt_id"], str) or not record["receipt_id"].strip():
            raise ReceiptError("receipt 记录缺 receipt_id")
        if record["data_nature"] != "synthetic_lab":
            raise ReceiptError("报告只能引用 data_nature=synthetic_lab 的实验室 receipt")
        if record["executed"] is not False:
            raise ReceiptError("receipt 记录 executed 必须是 false")
        refs.append({
            "receipt_id": record["receipt_id"],
            "data_nature": record["data_nature"],
            "source": record["source"],
            "bundle_sha256": record["bundle_sha256"],
            "executed": False,
            "label": record["label"],
        })
    return refs


def render_receipt_section(records: Iterable[Dict[str, Any]]) -> str:
    """报告里的实验室 receipt 小节：逐条带 receipt_id / data_nature / executed=false。"""
    refs = report_references(records)
    if not refs:
        return ("## 实验室 receipt（synthetic_lab）\n"
                "- 无：本报告未导入任何实验室 receipt（synthetic_lab，非真实目标后渗透结果）。\n")
    lines = ["## 实验室 receipt（synthetic_lab，非真实目标后渗透结果）", ""]
    for ref in refs:
        lines.append(
            f"- receipt_id={ref['receipt_id']} data_nature={ref['data_nature']} "
            f"source={ref['source']} bundle_sha256={ref['bundle_sha256']} "
            f"executed=false label={ref['label']}"
        )
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ runner 适配入口


def validate_campaign_receipts(*, campaign_dir: str, receipts_dir: str,
                               profile: str) -> Dict[str, Any]:
    """Task 2 lab-post 适配入口：只读校验 receipts/ 里的掉盘 bundle 并 attach。

    返回 ``{"ok", "accepted", "receipt_ids", "references", "errors"}``；
    任意一份不合格即整批 fail-closed（不写副本、不写索引、不改案件状态）。
    canonical 副本（receipts/<receipt_id>.json）+ index.json 已存在时是幂等的，
    供 resume 反复调用。
    """
    if profile not in PROFILES:
        raise ReceiptError(f"profile 必须是 {PROFILES} 之一：{profile!r}")
    camp = Campaign.load(campaign_dir)
    receipts_abs = os.path.abspath(receipts_dir)
    expected = os.path.join(camp.root, "receipts")
    if receipts_abs != expected:
        raise ReceiptError("receipts_dir 必须是案件自己的 receipts 目录")
    if os.path.islink(receipts_abs):
        raise ReceiptError("receipts 目录不得是符号链接")
    if not os.path.isdir(receipts_abs):
        raise ReceiptError(f"receipts 目录不存在：{receipts_dir}")
    if profile != "local-lab" or camp.spec.profile != profile:
        return {"ok": False, "accepted": 0, "receipt_ids": [], "references": [],
                "errors": [f"profile_rejects_lab_receipt:{profile}"]}

    files: List[str] = []
    for name in sorted(os.listdir(receipts_abs)):
        if name.startswith(".") or name == "index.json":
            continue
        path = os.path.join(receipts_abs, name)
        st = _lstat_or_none(path)
        if st is None or stat.S_ISDIR(st.st_mode):
            continue
        files.append(path)
    if not files:
        return {"ok": False, "accepted": 0, "receipt_ids": [], "references": [],
                "errors": ["no_receipts"]}

    bundles: List[Tuple[str, ReceiptBundle]] = []
    errors: List[str] = []
    for path in files:
        try:
            bundle = ReceiptBundle.load(path)
        except ReceiptError as exc:
            errors.append(f"{os.path.basename(path)}: {exc}")
            continue
        result = bundle.validate(profile=profile)
        if not result.ok:
            errors.append(f"{os.path.basename(path)}: " + ",".join(result.errors))
            continue
        bundles.append((path, bundle))
    if errors:
        return {"ok": False, "accepted": 0, "receipt_ids": [], "references": [],
                "errors": errors}

    index_path = os.path.join(receipts_abs, "index.json")
    try:
        known = {item["receipt_id"]: item for item in ReceiptBundle._load_index(index_path)}
    except ReceiptError as exc:
        return {"ok": False, "accepted": 0, "receipt_ids": [], "references": [],
                "errors": [str(exc)]}
    precheck: List[str] = []
    for path, bundle in bundles:
        dest = os.path.join(receipts_abs, bundle.receipt_id + ".json")
        if os.path.abspath(path) == os.path.abspath(dest) and bundle.receipt_id not in known:
            precheck.append(
                f"{os.path.basename(path)}: canonical copy present without index record")
    if precheck:
        return {"ok": False, "accepted": 0, "receipt_ids": [], "references": [],
                "errors": precheck}

    records_by_id = dict(known)
    for path, bundle in bundles:
        dest = os.path.join(receipts_abs, bundle.receipt_id + ".json")
        if os.path.abspath(path) == os.path.abspath(dest):
            continue                     # 已在索引里的 canonical 副本（resume）
        try:
            attached = bundle.attach(camp)
        except CampaignError as exc:
            return {"ok": False, "accepted": 0, "receipt_ids": [], "references": [],
                    "errors": [f"attach_failed: {exc}"]}
        for record in attached:
            records_by_id[record["receipt_id"]] = record
    records = [records_by_id[rid] for rid in sorted(records_by_id)]
    return {
        "ok": True,
        "accepted": len(records),
        "receipt_ids": [record["receipt_id"] for record in records],
        "references": report_references(records),
        "errors": [],
    }
