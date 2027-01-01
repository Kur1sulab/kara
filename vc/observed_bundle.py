"""只读导入 Kara 运行包：保留 observed_target 语义，不执行包内内容。"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sqlite3
import tempfile
import zipfile
from pathlib import PurePosixPath
from typing import Any, Dict, List, Tuple
from urllib.parse import urlsplit

from .campaign import Campaign, CampaignError, _atomic_write, _dumps, _now
from .chain import evidence_id

SCHEMA_BUNDLE = "kara.observed-bundle/v1"
DATA_NATURE = "observed_target"
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_MEMBERS = 10_000


def _regular_file(path: str) -> None:
    if os.path.islink(path) or not os.path.isfile(path):
        raise CampaignError(f"observed bundle 不是普通文件：{path}")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
        raise CampaignError(f"observed bundle 存在别名文件：{path}")


def _archive_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _safe_member(name: str) -> str:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise CampaignError("ZIP 成员名非法")
    if name.startswith("/") or "\\" in name:
        raise CampaignError(f"ZIP 成员路径非法：{name}")
    p = PurePosixPath(name)
    if any(part in ("", ".", "..") for part in p.parts):
        raise CampaignError(f"ZIP 成员路径越界：{name}")
    return "/".join(p.parts)


def _target_from_member(name: str) -> str:
    parts = name.split("/")
    for marker in ("out", "strike"):
        if marker in parts:
            idx = parts.index(marker)
            if idx + 1 < len(parts) and parts[idx + 1] not in ("findings.json", "evidence"):
                return parts[idx + 1]
    return ""


def _target_key(value: str) -> str:
    raw = str(value or "").strip()
    if "://" in raw:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").lower().rstrip(".")
        return host or raw.lower()
    return raw.split("/", 1)[0].split(":", 1)[0].lower().rstrip(".")


def _target_for_member(value: str) -> str:
    raw = str(value or "").strip()
    if "://" in raw:
        parsed = urlsplit(raw)
        return (parsed.hostname or raw).lower().rstrip(".")
    return raw.split("/", 1)[0].lower().rstrip(".")


def _severity(value: Any) -> str:
    raw = str(value or "info").strip().lower()
    aliases = {"严重": "critical", "高": "high", "中": "medium", "低": "low", "信息": "info"}
    return aliases.get(raw, raw if raw in {"critical", "high", "medium", "low", "info"} else "info")


def _state_for_finding(row: Dict[str, Any]) -> Tuple[str, str]:
    # 观察包里的 L1/待验证永远保留 uncertain；只有原始记录明确达到 L2/L3 才进入 verified。
    level = str(row.get("level") or "").upper()
    status = str(row.get("status") or row.get("state") or "").lower()
    pipe = str(row.get("pipe_state") or "").lower()
    verify = str(row.get("verify_state") or "").lower()
    if (level in {"L2", "L3"} or pipe == "verified" or verify in {"still", "alive"}
            or status in {"verified", "confirmed", "真报"}):
        return "verified", "observed_bundle_l2_or_explicit_verified"
    if (pipe == "refuted" or verify in {"gone", "dead"}
            or status in {"refuted", "误报", "false_positive"}):
        return "refuted", "observed_bundle_explicit_refuted"
    return "uncertain", "observed_bundle_l1_or_unverified"


def _db_member_for_row(row: Dict[str, Any], member_raw: Dict[str, bytes],
                       db_name: str) -> str:
    raw_path = str(row.get("files") or "").replace("\\", "/").lower()
    target = str(row.get("asset") or "").strip().lower().rstrip(".")
    basename = raw_path.rsplit("/", 1)[-1] if raw_path else ""
    if target and basename:
        suffix = f"/out/{target}/{basename}"
        for name in member_raw:
            if name.lower().endswith(suffix):
                return name
    return db_name


def _load_db_findings(raw: bytes, db_name: str, member_raw: Dict[str, bytes],
                      by_name: Dict[str, Dict[str, Any]],
                      targets: List[str]) -> List[Dict[str, Any]]:
    """从 Kara 自己的 SQLite 台账只读提取 findings；文件包优先作证据引用。"""
    tmp_path = ""
    con = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="kara-observed-", suffix=".db")
        os.close(fd)
        with open(tmp_path, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        con = sqlite3.connect(f"file:{tmp_path}?mode=ro&immutable=1", uri=True)
        cur = con.execute("SELECT * FROM findings ORDER BY id")
        columns = [str(x[0]) for x in cur.description or ()]
        rows = [dict(zip(columns, row)) for row in cur.fetchall()]
    except sqlite3.Error as exc:
        raise CampaignError(f"observed bundle SQLite 损坏：{db_name}: {exc}")
    finally:
        if con is not None:
            con.close()
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    out: List[Dict[str, Any]] = []
    db_digest = by_name.get(db_name, {}).get("sha256") or ""
    for row in rows:
        asset = str(row.get("asset") or "").strip()
        endpoint = str(row.get("endpoint") or "").strip()
        target = asset or endpoint
        if not target:
            continue
        host = _target_for_member(target)
        if host and host not in targets:
            targets.append(host)
        state, reason = _state_for_finding(row)
        source_member = _db_member_for_row(row, member_raw, db_name)
        digest = by_name.get(source_member, {}).get("sha256") or db_digest
        eid = evidence_id(digest)
        fid = "obs-db-" + hashlib.sha256(
            f"{db_name}:{row.get('id') or row.get('key') or len(out)}".encode()).hexdigest()[:16]
        out.append({
            "finding_id": fid, "db_id": 0,
            "target": target, "asset": asset, "endpoint": endpoint,
            "title": str(row.get("title") or ""), "sev": _severity(row.get("sev")),
            "param": str(row.get("param") or ""), "cve": str(row.get("cve") or ""),
            "sources": str(row.get("sources") or "observed-bundle:kara-db"),
            "evidence": str(row.get("evidence") or "")[:8000],
            "repro": str(row.get("repro") or "")[:2000],
            "files": f"raw/observed-bundle/{source_member}",
            "state": state, "reason": reason,
            "evidence_ids": [eid] if eid else [],
            "data_nature": DATA_NATURE, "observed_bundle": True,
            "level": "", "confidence": "", "source_member": source_member,
            "source_db_id": row.get("id"),
        })
    return out


def _finding_key(finding: Dict[str, Any]) -> Tuple[str, str, str, str]:
    return (
        _target_key(str(finding.get("target") or finding.get("asset") or "")),
        str(finding.get("title") or "").strip().lower(),
        str(finding.get("sev") or "info").strip().lower(),
        str(finding.get("endpoint") or "").strip().lower(),
    )


def _merge_findings(primary: List[Dict[str, Any]], secondary: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """DB 台账优先，strike JSON 作为补充；重复项合并证据引用而不重复计数。"""
    out: List[Dict[str, Any]] = []
    by_key: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    for row in list(primary) + list(secondary):
        key = _finding_key(row)
        old = by_key.get(key)
        if old is None:
            by_key[key] = row
            out.append(row)
            continue
        old["evidence_ids"] = list(dict.fromkeys(
            list(old.get("evidence_ids") or []) + list(row.get("evidence_ids") or [])))
        old["sources"] = ",".join(dict.fromkeys(filter(None, (
            str(old.get("sources") or ""), str(row.get("sources") or "")))))
        if not old.get("repro") and row.get("repro"):
            old["repro"] = row["repro"]
    return out


def _read_json(raw: bytes, name: str) -> Dict[str, Any]:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CampaignError(f"observed bundle JSON 损坏：{name}: {exc}")
    if not isinstance(doc, dict):
        raise CampaignError(f"observed bundle JSON 顶层不是对象：{name}")
    return doc


def load_bundle(path: str) -> Dict[str, Any]:
    """读取 ZIP 元数据、targets/findings/runs；不执行任何成员。"""
    p = os.path.abspath(os.path.expanduser(path))
    _regular_file(p)
    if os.path.getsize(p) > MAX_ARCHIVE_BYTES:
        raise CampaignError("observed bundle 压缩包过大")
    if not zipfile.is_zipfile(p):
        raise CampaignError("observed bundle 不是有效 ZIP")
    archive_sha = _archive_sha256(p)
    members: List[Dict[str, Any]] = []
    member_raw: Dict[str, bytes] = {}
    findings: List[Dict[str, Any]] = []
    targets: List[str] = []
    runs: List[Dict[str, Any]] = []
    seen = set()
    total = 0
    with zipfile.ZipFile(p, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            raise CampaignError("observed bundle 成员过多")
        for info in infos:
            raw_member_name = info.filename
            name = _safe_member(raw_member_name)
            if name in seen:
                raise CampaignError(f"observed bundle 成员重复：{name}")
            seen.add(name)
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise CampaignError(f"observed bundle 拒绝符号链接成员：{name}")
            is_dir = raw_member_name.endswith("/")
            size = int(info.file_size or 0)
            if not is_dir and size > MAX_MEMBER_BYTES:
                raise CampaignError(f"observed bundle 成员过大：{name}")
            total += size
            if total > MAX_TOTAL_BYTES:
                raise CampaignError("observed bundle 解压总量过大")
            try:
                raw = b"" if is_dir else zf.read(info)
            except (zipfile.BadZipFile, OSError) as exc:
                raise CampaignError(f"observed bundle 成员读取失败：{name}: {exc}")
            if not is_dir:
                member_raw[name] = raw
            members.append({
                "name": name, "size": size,
                "sha256": hashlib.sha256(raw).hexdigest() if not is_dir else "",
                "is_dir": is_dir,
            })

    by_name = {m["name"]: m for m in members}
    for name, raw in member_raw.items():
        if not name.endswith("/strike/findings.json"):
            continue
        doc = _read_json(raw, name)
        target = str(doc.get("target") or _target_from_member(name) or "").strip()
        if target and target not in targets:
            targets.append(target)
        items = doc.get("findings") or []
        if not isinstance(items, list):
            continue
        strike_root = name[: -len("findings.json")]
        for idx, item in enumerate(items, 1):
            if not isinstance(item, dict):
                continue
            state, reason = _state_for_finding(item)
            fid_seed = f"{name}:{item.get('id') or idx}".encode("utf-8")
            fid = "obs-" + hashlib.sha256(fid_seed).hexdigest()[:16]
            raw_ref = str(item.get("raw_ref") or "").replace("\\", "/").lstrip("/")
            evidence_member = ""
            if raw_ref:
                candidate = strike_root + raw_ref
                if candidate in member_raw:
                    evidence_member = candidate
            evidence_member = evidence_member or name
            evidence_digest = by_name.get(evidence_member, {}).get("sha256") or ""
            eid = evidence_id(evidence_digest)
            if eid:
                evidence_ids = [eid]
            else:
                evidence_ids = []
            finding_target = str(item.get("target") or target)
            findings.append({
                "finding_id": fid, "db_id": 0,
                "target": finding_target, "asset": str(item.get("host") or finding_target),
                "endpoint": finding_target, "title": str(item.get("name") or item.get("title") or ""),
                "sev": _severity(item.get("severity")), "param": "",
                "cve": str(item.get("cve") or ""),
                "sources": "observed-bundle:litmus-strike",
                "evidence": str(item.get("evidence") or "")[:8000],
                "repro": str(item.get("repro") or "")[:2000],
                "files": f"raw/observed-bundle/{evidence_member}",
                "state": state, "reason": reason,
                "evidence_ids": evidence_ids,
                "data_nature": DATA_NATURE, "observed_bundle": True,
                "level": str(item.get("level") or ""),
                "confidence": str(item.get("confidence") or ""),
                "source_member": name,
            })
    db_name = next((name for name in member_raw
                    if name.lower().endswith(".db") and "kara" in name.lower()), "")
    if db_name:
        db_findings = _load_db_findings(member_raw[db_name], db_name, member_raw,
                                        by_name, targets)
        # kara-vuln.db 是本产品的规范台账；strike JSON 仍作为 raw 证据保留，
        # 但不再把同一轮的摘要行额外计成第二条 finding。
        findings = db_findings or findings
    by_target: Dict[str, List[Dict[str, Any]]] = {}
    for finding in findings:
        by_target.setdefault(_target_key(str(finding.get("target") or "")), []).append(finding)
    for target in targets:
        group = by_target.get(_target_key(target), [])
        states = {str(f.get("state") or "uncertain") for f in group}
        if "verified" in states:
            state, reason = "verified", "observed_bundle_has_l2_or_explicit_verified"
        else:
            state, reason = "uncertain", "observed_bundle_l1_or_unverified"
        runs.append({
            "run_id": "observed-" + hashlib.sha256(target.encode()).hexdigest()[:16],
            "job_id": "observed-bundle", "target": target,
            "scan_status": "ok", "state": state, "reason": reason,
            "waf_state": "", "waf": "", "error": "",
            "finding_db_ids": [], "finding_ids": [f["finding_id"] for f in group],
            "findings_count": len(group), "evidence_ids": sorted({eid for f in group for eid in f.get("evidence_ids", [])}),
            "observed_at": _now(), "data_nature": DATA_NATURE, "observed_bundle": True,
        })
    if not targets:
        raise CampaignError("observed bundle 没有可用目标")
    return {
        "schema": SCHEMA_BUNDLE, "path": p, "archive_sha256": archive_sha,
        "members": members, "member_raw": member_raw,
        "targets": targets, "findings": findings, "runs": runs,
        "stats": {"members": len(members), "files": len(member_raw),
                  "targets": len(targets), "findings": len(findings)},
    }


def extract_bundle(bundle: Dict[str, Any], campaign: Campaign) -> Dict[str, str]:
    """把成员以 raw/observed-bundle 下的证据副本落盘并登记 manifest。"""
    mapping: Dict[str, str] = {}
    raw_map = bundle.get("member_raw") or {}
    for name, raw in raw_map.items():
        rel = f"raw/observed-bundle/{name}"
        dst = os.path.join(campaign.root, *rel.split("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        _atomic_write(dst, raw)
        campaign.manifest.add(rel, source="observed-bundle", observed_at=_now(), data_nature=DATA_NATURE)
        mapping[name] = rel
    meta = {k: v for k, v in bundle.items() if k not in {"member_raw", "findings", "runs"}}
    meta["findings_count"] = len(bundle.get("findings") or [])
    meta["runs_count"] = len(bundle.get("runs") or [])
    meta_rel = "raw/observed-bundle/_archive-manifest.json"
    meta_path = os.path.join(campaign.root, *meta_rel.split("/"))
    _atomic_write(meta_path, _dumps(meta))
    campaign.manifest.add(meta_rel, source="observed-bundle:manifest", observed_at=_now(), data_nature=DATA_NATURE)
    return mapping


__all__ = ["SCHEMA_BUNDLE", "DATA_NATURE", "load_bundle", "extract_bundle"]
