"""Campaign 合同与原子状态核心的行为测试（Task 1）。

覆盖：创建/加载、阶段迁移与非法倒退、append-only 事件、原子替换失败恢复、
manifest 哈希/体积校验、缺失文件、symlink/hardlink/越界路径 fail-closed、
显式 data_nature、坏 JSON 拒绝、幂等 load、resume 选第一个未完成阶段。
全部在本地临时目录里跑，不联网、不依赖引擎。
"""

import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vc import campaign  # noqa: E402
from vc.campaign import (Campaign, CampaignError, CampaignSpec, EvidenceManifest,  # noqa: E402
                         DATA_NATURES, STAGES)

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "campaign")
EVIDENCE_FIXTURE = os.path.join(FIXTURES, "raw-evidence.json")
SCOPE_FIXTURE = os.path.join(FIXTURES, "scope-sample.json")


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


class CampaignCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="kara-campaign-test-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name
        self.root = os.path.join(self.tmp, "campaign-case")
        self.spec = CampaignSpec.from_targets(
            ["127.0.0.1:18099"], profile="default", budget={"wall_seconds": 60})

    def create(self):
        return Campaign.create(self.root, self.spec)

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def state_bytes(self):
        return read_bytes(self.path("state.json"))

    def copy_fixture(self, rel="raw/evidence.json", src=EVIDENCE_FIXTURE):
        dst = self.path(*rel.split("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(src, "rb") as fh:
            data = fh.read()
        with open(dst, "wb") as fh:
            fh.write(data)
        return dst


class TestCampaignSpec(unittest.TestCase):
    def test_from_targets_normalizes_dedupes_and_defaults_to_synthetic(self):
        spec = CampaignSpec.from_targets(
            [" 127.0.0.1:18099 ", "127.0.0.1:18099", "http://127.0.0.1:18099/"])
        self.assertEqual(spec.targets, ("127.0.0.1:18099", "http://127.0.0.1:18099/"))
        self.assertEqual(spec.profile, "default")
        self.assertEqual(spec.data_nature, "synthetic_lab")
        self.assertEqual(spec.budget, {"wall_seconds": 600})
        self.assertNotEqual(spec.data_nature, "real")
        self.assertIn(spec.data_nature, DATA_NATURES)

    def test_explicit_data_nature_and_budget_are_kept(self):
        spec = CampaignSpec.from_targets(
            ["10.0.0.5"], profile="local-lab", budget={"wall_seconds": 30, "max_requests": 12},
            data_nature="observed_target")
        self.assertEqual(spec.profile, "local-lab")
        self.assertEqual(spec.data_nature, "observed_target")
        self.assertEqual(spec.budget, {"wall_seconds": 30, "max_requests": 12})

    def test_budget_input_is_copied(self):
        budget = {"wall_seconds": 10}
        spec = CampaignSpec.from_targets(["10.0.0.5"], budget=budget)
        budget["wall_seconds"] = 999
        self.assertEqual(spec.budget, {"wall_seconds": 10})

    def test_rejects_missing_or_invalid_inputs(self):
        bad_calls = [
            lambda: CampaignSpec.from_targets([]),
            lambda: CampaignSpec.from_targets([""]),
            lambda: CampaignSpec.from_targets(["   "]),
            lambda: CampaignSpec.from_targets([123]),
            lambda: CampaignSpec.from_targets(None),
            lambda: CampaignSpec.from_targets(["a b"]),
            lambda: CampaignSpec.from_targets(["x\ty"]),
            lambda: CampaignSpec.from_targets(["10.0.0.5"], profile="prod"),
            lambda: CampaignSpec.from_targets(["10.0.0.5"], data_nature="real"),
            lambda: CampaignSpec.from_targets(["10.0.0.5"], data_nature=""),
            lambda: CampaignSpec.from_targets(["10.0.0.5"], budget={"wall_seconds": -1}),
            lambda: CampaignSpec.from_targets(["10.0.0.5"], budget={"wall_seconds": True}),
            lambda: CampaignSpec.from_targets(["10.0.0.5"], budget="60"),
            lambda: CampaignSpec.from_targets(["10.0.0.5"], budget=[60]),
        ]
        for i, call in enumerate(bad_calls):
            with self.subTest(i=i):
                with self.assertRaises(CampaignError):
                    call()

    def test_scope_fixture_matches_contract(self):
        with open(SCOPE_FIXTURE, encoding="utf-8") as fh:
            doc = json.load(fh)
        spec = CampaignSpec.from_targets(doc["targets"], profile=doc["profile"],
                                         budget=doc["budget"], data_nature=doc["data_nature"])
        self.assertEqual(spec.data_nature, "synthetic_lab")
        self.assertEqual(list(spec.targets), doc["targets"])


class TestCreateLoad(CampaignCase):
    def test_create_writes_full_contract(self):
        camp = self.create()
        for rel in ("scope.json", "state.json", "events.jsonl", "findings.json",
                    "attack-paths.json", "evidence/manifest.json"):
            self.assertTrue(os.path.isfile(self.path(*rel.split("/"))), rel)
        for sub in ("raw", "evidence", "receipts"):
            self.assertTrue(os.path.isdir(self.path(sub)), sub)
        self.assertEqual(read_bytes(self.path("events.jsonl")), b"")
        state = json.loads(read_bytes(self.path("state.json")))
        required = ("schema", "campaign_id", "profile", "data_nature", "targets", "budget",
                    "stage", "status", "stop_reason", "created_at", "updated_at")
        for key in required:
            self.assertIn(key, state)
        self.assertEqual(state["schema"], "kara.campaign/v1")
        self.assertTrue(state["campaign_id"])
        self.assertEqual(state["profile"], "default")
        self.assertEqual(state["data_nature"], "synthetic_lab")
        self.assertEqual(state["targets"], ["127.0.0.1:18099"])
        self.assertEqual(state["budget"], {"wall_seconds": 60})
        self.assertEqual(state["stage"], "intake")
        self.assertEqual(state["status"], "pending")
        self.assertEqual(state["stop_reason"], "")
        self.assertEqual([s["stage"] for s in state["stages"]], list(STAGES))
        scope = json.loads(read_bytes(self.path("scope.json")))
        self.assertEqual(scope["schema"], "kara.scope/v1")
        self.assertEqual(scope["campaign_id"], state["campaign_id"])
        self.assertEqual(scope["data_nature"], "synthetic_lab")
        self.assertEqual(scope["targets"], state["targets"])
        manifest = json.loads(read_bytes(self.path("evidence/manifest.json")))
        self.assertEqual(manifest["schema"], "kara.evidence-manifest/v1")
        self.assertEqual(manifest["items"], [])
        paths = json.loads(read_bytes(self.path("attack-paths.json")))
        self.assertEqual(paths["confirmed_paths"], [])
        self.assertEqual(paths["inferred_paths"], [])
        self.assertEqual(paths["dead_ends"], [])
        self.assertEqual(camp.state, state)
        self.assertEqual([n for n in os.listdir(self.root) if n.startswith(".tmp-")], [])

    def test_load_is_idempotent(self):
        first = self.create()
        second = Campaign.load(self.root)
        third = Campaign.load(self.root)
        self.assertEqual(first.state, second.state)
        self.assertEqual(second.state, third.state)
        self.assertEqual(first.spec, second.spec)
        report = second.manifest.verify()
        self.assertTrue(report["ok"])
        self.assertEqual(report["checked"], 0)

    def test_create_refuses_non_empty_dir_and_symlink_root(self):
        os.makedirs(self.root)
        with open(self.path("keep.txt"), "w", encoding="utf-8") as fh:
            fh.write("x")
        with self.assertRaises(CampaignError):
            Campaign.create(self.root, self.spec)
        self.assertEqual(os.listdir(self.root), ["keep.txt"])
        file_root = os.path.join(self.tmp, "plain-file")
        with open(file_root, "w", encoding="utf-8") as fh:
            fh.write("x")
        with self.assertRaises(CampaignError):
            Campaign.create(file_root, self.spec)
        real = os.path.join(self.tmp, "real-root")
        os.makedirs(real)
        link = os.path.join(self.tmp, "link-root")
        os.symlink(real, link)
        with self.assertRaises(CampaignError):
            Campaign.create(link, self.spec)

    def test_load_rejects_corrupt_bad_schema_and_symlink_state(self):
        self.create()
        good = self.state_bytes()
        with open(self.path("state.json"), "wb") as fh:
            fh.write(b"{not json")
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        state = json.loads(good)
        del state["data_nature"]
        with open(self.path("state.json"), "wb") as fh:
            fh.write(json.dumps(state).encode("utf-8"))
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        backup = os.path.join(self.tmp, "state-backup.json")
        with open(backup, "wb") as fh:
            fh.write(good)
        os.unlink(self.path("state.json"))
        os.symlink(backup, self.path("state.json"))
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        os.unlink(self.path("state.json"))
        with open(self.path("state.json"), "wb") as fh:
            fh.write(good)
        self.assertEqual(Campaign.load(self.root).state["stage"], "intake")


class TestTransitions(CampaignCase):
    def test_valid_forward_progression_and_resume_stage(self):
        camp = self.create()
        self.assertEqual(camp.resume_stage(), "intake")
        camp.transition("intake", "running")
        self.assertEqual(camp.state["status"], "running")
        camp.transition("intake", "completed")
        camp.transition("recon", "running", metrics={"targets_done": 0, "targets_total": 1})
        self.assertEqual(camp.state["stage"], "recon")
        camp.transition("recon", "completed", metrics={"targets_done": 1, "targets_total": 1})
        self.assertEqual(camp.state["status"], "completed")
        self.assertEqual(camp.state["stop_reason"], "")
        self.assertEqual(camp.resume_stage(), "validate")
        reloaded = Campaign.load(self.root)
        self.assertEqual(reloaded.state, camp.state)
        recon = [s for s in reloaded.state["stages"] if s["stage"] == "recon"][0]
        self.assertEqual(recon["metrics"]["targets_done"], 1)
        lines = read_bytes(self.path("events.jsonl")).decode("utf-8").splitlines()
        self.assertEqual([json.loads(x)["seq"] for x in lines], [1, 2, 3, 4])
        self.assertEqual([json.loads(x)["kind"] for x in lines], ["stage"] * 4)

    def test_illegal_backward_transition_preserves_state(self):
        camp = self.create()
        camp.transition("intake", "completed")
        camp.transition("recon", "running")
        before_state = self.state_bytes()
        before_events = read_bytes(self.path("events.jsonl"))
        with self.assertRaises(CampaignError):
            camp.transition("intake", "running")
        self.assertEqual(self.state_bytes(), before_state)
        self.assertEqual(read_bytes(self.path("events.jsonl")), before_events)
        self.assertEqual(camp.state["stage"], "recon")
        self.assertEqual(Campaign.load(self.root).state["stage"], "recon")

    def test_rejects_status_regression_and_forward_skip(self):
        camp = self.create()
        camp.transition("intake", "completed")
        camp.transition("recon", "completed")
        before = self.state_bytes()
        for stage, status in (("recon", "running"), ("recon", "pending"),
                              ("report", "running"), ("validate", "pending")):
            with self.subTest(stage=stage, status=status):
                with self.assertRaises(CampaignError):
                    camp.transition(stage, status)
        self.assertEqual(self.state_bytes(), before)

    def test_blocked_stop_reason_resume_and_clear(self):
        camp = self.create()
        camp.transition("intake", "completed")
        camp.transition("recon", "blocked", reason="waf_blocked", metrics={"blocked": 1})
        self.assertEqual(camp.state["status"], "blocked")
        self.assertEqual(camp.state["stop_reason"], "waf_blocked")
        self.assertEqual(camp.resume_stage(), "recon")
        reloaded = Campaign.load(self.root)
        self.assertEqual(reloaded.state["stop_reason"], "waf_blocked")
        camp.transition("recon", "running")
        self.assertEqual(camp.state["stop_reason"], "")
        camp.transition("recon", "completed")
        self.assertEqual(camp.resume_stage(), "validate")

    def test_skipped_stage_counts_complete_and_finish_returns_none(self):
        camp = self.create()
        for stage in ("intake", "recon", "validate", "graph"):
            camp.transition(stage, "completed")
        camp.transition("lab-post", "skipped", reason="profile=default")
        self.assertEqual(camp.state["stop_reason"], "")
        self.assertEqual(camp.resume_stage(), "report")
        camp.transition("report", "running")
        camp.transition("report", "completed")
        self.assertIsNone(camp.resume_stage())
        self.assertIsNone(Campaign.load(self.root).resume_stage())

    def test_invalid_stage_status_or_metrics_rejected(self):
        camp = self.create()
        before = self.state_bytes()
        for stage, status in (("nope", "running"), ("intake", "weird")):
            with self.subTest(stage=stage, status=status):
                with self.assertRaises(CampaignError):
                    camp.transition(stage, status)
        with self.assertRaises(CampaignError):
            camp.transition("intake", "running", metrics=[1, 2])
        with self.assertRaises(CampaignError):
            camp.transition("intake", "running", metrics={"bad": object()})
        self.assertEqual(self.state_bytes(), before)

    def test_atomic_replace_failure_keeps_last_valid_state(self):
        camp = self.create()
        camp.transition("intake", "completed")
        before_state = self.state_bytes()
        before_events = read_bytes(self.path("events.jsonl"))
        real_replace = os.replace

        def boom(src, dst, *args, **kwargs):
            if str(dst).endswith("state.json"):
                raise OSError("injected replace failure")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(campaign.os, "replace", side_effect=boom):
            with self.assertRaises(OSError):
                camp.transition("recon", "running", metrics={"targets_done": 0})
        self.assertEqual(self.state_bytes(), before_state)
        self.assertEqual(read_bytes(self.path("events.jsonl")), before_events)
        self.assertEqual(camp.state["stage"], "intake")
        self.assertEqual(camp.state["status"], "completed")
        self.assertEqual([n for n in os.listdir(self.root) if n.startswith(".tmp-")], [])
        loaded = Campaign.load(self.root)
        self.assertEqual(loaded.state["stage"], "intake")
        self.assertEqual(loaded.state["status"], "completed")
        camp.transition("recon", "running")
        self.assertEqual(Campaign.load(self.root).state["stage"], "recon")

    def test_stale_instance_fails_closed_and_cannot_regress_completed(self):
        stale = self.create()
        fresh = Campaign.load(self.root)
        fresh.transition("intake", "running")
        fresh.transition("intake", "completed")
        before_state = self.state_bytes()
        before_events = read_bytes(self.path("events.jsonl"))
        with self.assertRaises(CampaignError):
            stale.transition("intake", "running")
        with self.assertRaises(CampaignError):
            stale.transition("recon", "running")
        self.assertEqual(self.state_bytes(), before_state)
        self.assertEqual(read_bytes(self.path("events.jsonl")), before_events)
        self.assertEqual(stale.state["status"], "pending")

        loaded = Campaign.load(self.root)
        self.assertEqual(loaded.state["stages"][0]["status"], "completed")
        loaded.transition("recon", "running")
        with self.assertRaises(CampaignError):
            fresh.transition("recon", "running")
        self.assertEqual(Campaign.load(self.root).state["stage"], "recon")

    def test_event_write_failure_rolls_back_state_bytes_and_memory(self):
        camp = self.create()
        camp.transition("intake", "completed")
        before_state = self.state_bytes()
        before_events = read_bytes(self.path("events.jsonl"))
        real_replace = os.replace

        def boom(src, dst, *args, **kwargs):
            if str(dst).endswith("events.jsonl"):
                raise OSError("injected event replace failure")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(campaign.os, "replace", side_effect=boom):
            with self.assertRaises(OSError):
                camp.transition("recon", "running", metrics={"targets_done": 0})
        self.assertEqual(self.state_bytes(), before_state)
        self.assertEqual(read_bytes(self.path("events.jsonl")), before_events)
        self.assertEqual(camp.state["stage"], "intake")
        self.assertEqual(camp.state["status"], "completed")
        self.assertEqual([n for n in os.listdir(self.root) if n.startswith(".tmp-")], [])
        loaded = Campaign.load(self.root)
        self.assertEqual(loaded.state, camp.state)
        camp.transition("recon", "running")
        self.assertEqual(Campaign.load(self.root).state["stage"], "recon")

    def test_load_detects_corrupt_state_events_mismatch(self):
        camp = self.create()
        camp.transition("intake", "completed")
        good_state = self.state_bytes()
        good_events = read_bytes(self.path("events.jsonl"))
        recs = [json.loads(line) for line in good_events.decode("utf-8").splitlines()]
        recs[-1]["payload"]["status"] = "running"
        tampered = "".join(json.dumps(r, sort_keys=True) + "\n"
                           for r in recs).encode("utf-8")
        with open(self.path("events.jsonl"), "wb") as fh:
            fh.write(tampered)
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        with open(self.path("events.jsonl"), "wb") as fh:
            fh.write(good_events)

        doc = json.loads(good_state)
        doc["status"] = "running"
        doc["stages"][0]["status"] = "running"
        with open(self.path("state.json"), "wb") as fh:
            fh.write(json.dumps(doc).encode("utf-8"))
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        with open(self.path("state.json"), "wb") as fh:
            fh.write(good_state)
        loaded = Campaign.load(self.root)
        self.assertEqual(loaded.state["status"], "completed")

    def test_stop_statuses_require_nonempty_reason(self):
        camp = self.create()
        camp.transition("intake", "completed")
        before_state = self.state_bytes()
        before_events = read_bytes(self.path("events.jsonl"))
        for status in ("blocked", "error", "stopped"):
            for reason in ("", "   ", "\t"):
                with self.subTest(status=status, reason=reason):
                    with self.assertRaises(CampaignError):
                        camp.transition("recon", status, reason=reason)
        self.assertEqual(self.state_bytes(), before_state)
        self.assertEqual(read_bytes(self.path("events.jsonl")), before_events)
        for status in ("blocked", "error", "stopped"):
            with self.subTest(status=status):
                root = os.path.join(self.tmp, f"stop-{status}")
                camp = Campaign.create(root, self.spec)
                camp.transition("intake", "completed")
                camp.transition("recon", status, reason="because")
                self.assertEqual(camp.state["stop_reason"], "because")
                self.assertEqual(Campaign.load(root).state["status"], status)


class TestEvents(CampaignCase):
    def test_append_only_numbered(self):
        camp = self.create()
        e1 = camp.append_event("note", {"text": "one"})
        self.assertEqual(e1, "evt-000001")
        after_first = read_bytes(self.path("events.jsonl"))
        e2 = camp.append_event("note", {"text": "two"})
        self.assertEqual(e2, "evt-000002")
        after_second = read_bytes(self.path("events.jsonl"))
        self.assertTrue(after_second.startswith(after_first))
        lines = after_second.decode("utf-8").splitlines()
        recs = [json.loads(x) for x in lines]
        self.assertEqual([r["seq"] for r in recs], [1, 2])
        self.assertEqual([r["id"] for r in recs], [e1, e2])
        self.assertEqual([r["kind"] for r in recs], ["note", "note"])
        self.assertEqual([r["payload"] for r in recs], [{"text": "one"}, {"text": "two"}])
        self.assertTrue(all(r["at"] for r in recs))
        self.assertEqual(Campaign.load(self.root).state["stage"], "intake")

    def test_duplicate_explicit_event_id_rejected(self):
        camp = self.create()
        eid = camp.append_event("audit", {"id": "dup-1", "v": 1})
        self.assertEqual(eid, "dup-1")
        before = read_bytes(self.path("events.jsonl"))
        with self.assertRaises(CampaignError):
            camp.append_event("audit", {"id": "dup-1", "v": 2})
        self.assertEqual(read_bytes(self.path("events.jsonl")), before)
        self.assertEqual(camp.append_event("audit", {"event_id": "dup-2"}), "dup-2")
        with self.assertRaises(CampaignError):
            camp.append_event("audit", {"event_id": "dup-2"})

    def test_invalid_kind_and_payload_rejected(self):
        camp = self.create()
        for kind, payload in (("", {}), ("  ", {}), ("x", []), ("x", "y"),
                              ("x", {"bad": object()}), ("x", {"nan": float("nan")})):
            with self.subTest(kind=kind, payload=payload):
                with self.assertRaises(CampaignError):
                    camp.append_event(kind, payload)
        self.assertEqual(read_bytes(self.path("events.jsonl")), b"")

    def test_corrupt_or_duplicate_events_rejected_and_recoverable(self):
        camp = self.create()
        camp.append_event("note", {"text": "one"})
        good = read_bytes(self.path("events.jsonl"))
        with open(self.path("events.jsonl"), "wb") as fh:
            fh.write(good + good)
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        with self.assertRaises(CampaignError):
            camp.append_event("note", {"text": "two"})
        with open(self.path("events.jsonl"), "wb") as fh:
            fh.write(good + b"{broken json\n")
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        with self.assertRaises(CampaignError):
            camp.append_event("note", {"text": "two"})
        with open(self.path("events.jsonl"), "wb") as fh:
            fh.write(good)
        self.assertEqual(Campaign.load(self.root).state["stage"], "intake")
        self.assertEqual(camp.append_event("note", {"text": "two"}), "evt-000002")

    def test_explicit_event_id_cannot_preempt_reserved_auto_format(self):
        camp = self.create()
        for bad in ("evt-000001", "evt-000002", "evt-123456", "evt-1234567"):
            for key in ("id", "event_id"):
                with self.subTest(bad=bad, key=key):
                    with self.assertRaises(CampaignError):
                        camp.append_event("note", {key: bad})
        self.assertEqual(read_bytes(self.path("events.jsonl")), b"")
        self.assertEqual(camp.append_event("note", {"text": "one"}), "evt-000001")
        after = read_bytes(self.path("events.jsonl"))
        with self.assertRaises(CampaignError):
            camp.append_event("note", {"id": "evt-000002"})
        self.assertEqual(read_bytes(self.path("events.jsonl")), after)
        self.assertEqual(camp.append_event("note", {"text": "two"}), "evt-000002")


class TestManifest(CampaignCase):
    def test_add_and_verify_roundtrip(self):
        camp = self.create()
        rel = "raw/evidence.json"
        path = self.copy_fixture(rel)
        rec = camp.manifest.add(rel, source="mock_engine", observed_at="2026-12-22T00:00:00Z",
                                data_nature="synthetic_lab")
        self.assertEqual(rec["path"], rel)
        self.assertEqual(rec["size"], os.path.getsize(path))
        self.assertEqual(rec["sha256"], sha256_of(path))
        self.assertEqual(rec["source"], "mock_engine")
        self.assertEqual(rec["observed_at"], "2026-12-22T00:00:00Z")
        self.assertEqual(rec["data_nature"], "synthetic_lab")
        on_disk = json.loads(read_bytes(self.path("evidence/manifest.json")))
        self.assertEqual(on_disk["items"], [rec])
        report = camp.manifest.verify()
        self.assertTrue(report["ok"])
        self.assertEqual(report["checked"], 1)
        self.assertEqual(report["verified_count"], 1)
        self.assertEqual(report["failed_count"], 0)
        self.assertEqual(report["items"][0]["actual_sha256"], rec["sha256"])
        self.assertEqual(report["data_natures"], ["synthetic_lab"])
        reloaded = Campaign.load(self.root)
        self.assertEqual(reloaded.manifest.verify(), report)

    def test_data_nature_must_be_explicit_and_known(self):
        camp = self.create()
        path = self.copy_fixture()
        with self.assertRaises(TypeError):
            camp.manifest.add("raw/evidence.json", source="mock_engine",
                              observed_at="2026-12-22T00:00:00Z")
        before = read_bytes(self.path("evidence/manifest.json"))
        for bad in ("", "real", "unknown", None):
            with self.subTest(bad=bad):
                with self.assertRaises(CampaignError):
                    camp.manifest.add("raw/evidence.json", source="mock_engine",
                                      observed_at="2026-12-22T00:00:00Z", data_nature=bad)
        with self.assertRaises(CampaignError):
            camp.manifest.add("raw/evidence.json", source="", observed_at="2026-12-22T00:00:00Z",
                              data_nature="synthetic_lab")
        with self.assertRaises(CampaignError):
            camp.manifest.add("raw/evidence.json", source="mock_engine", observed_at="",
                              data_nature="synthetic_lab")
        self.assertEqual(read_bytes(self.path("evidence/manifest.json")), before)
        self.assertTrue(os.path.isfile(path))

    def test_tamper_missing_and_recovery(self):
        camp = self.create()
        path = self.copy_fixture()
        camp.manifest.add("raw/evidence.json", source="mock_engine",
                          observed_at="2026-12-22T00:00:00Z", data_nature="synthetic_lab")
        original = read_bytes(path)
        with open(path, "wb") as fh:
            fh.write(original + b"tampered")
        report = camp.manifest.verify()
        self.assertFalse(report["ok"])
        self.assertEqual(report["failed_count"], 1)
        self.assertEqual(report["items"][0]["reason"], "sha256_mismatch")
        with open(path, "wb") as fh:
            fh.write(original)
        self.assertTrue(camp.manifest.verify()["ok"])
        os.unlink(path)
        report = camp.manifest.verify()
        self.assertFalse(report["ok"])
        self.assertEqual(report["items"][0]["reason"], "missing")
        with open(path, "wb") as fh:
            fh.write(original)
        self.assertTrue(camp.manifest.verify()["ok"])

    def test_symlink_and_hardlink_rejected_on_add(self):
        camp = self.create()
        real = self.copy_fixture("raw/real.json")
        link = self.path("raw", "link.json")
        os.symlink(real, link)
        with self.assertRaises(CampaignError):
            camp.manifest.add("raw/link.json", source="mock_engine",
                              observed_at="2026-12-22T00:00:00Z", data_nature="synthetic_lab")
        hard = self.path("raw", "hard.json")
        os.link(real, hard)
        for rel in ("raw/hard.json", "raw/real.json"):
            with self.subTest(rel=rel):
                with self.assertRaises(CampaignError):
                    camp.manifest.add(rel, source="mock_engine",
                                      observed_at="2026-12-22T00:00:00Z",
                                      data_nature="synthetic_lab")
        self.assertEqual(json.loads(read_bytes(self.path("evidence/manifest.json")))["items"], [])
        os.unlink(hard)
        os.unlink(link)
        rec = camp.manifest.add("raw/real.json", source="mock_engine",
                                observed_at="2026-12-22T00:00:00Z", data_nature="synthetic_lab")
        self.assertTrue(camp.manifest.verify()["ok"])
        self.assertEqual(rec["path"], "raw/real.json")

    def test_verify_detects_alias_after_registration(self):
        camp = self.create()
        path = self.copy_fixture("raw/evidence.json")
        camp.manifest.add("raw/evidence.json", source="mock_engine",
                          observed_at="2026-12-22T00:00:00Z", data_nature="synthetic_lab")
        self.assertTrue(camp.manifest.verify()["ok"])
        hard = self.path("raw", "hard.json")
        os.link(path, hard)
        report = camp.manifest.verify()
        self.assertFalse(report["ok"])
        self.assertIn("hardlink", report["items"][0]["reason"])
        os.unlink(hard)
        self.assertTrue(camp.manifest.verify()["ok"])
        moved = self.path("raw", "moved.json")
        os.rename(path, moved)
        os.symlink(moved, path)
        report = camp.manifest.verify()
        self.assertFalse(report["ok"])
        self.assertIn("符号链接", report["items"][0]["reason"])
        os.unlink(path)
        os.rename(moved, path)
        self.assertTrue(camp.manifest.verify()["ok"])

    def test_outside_root_and_metadata_paths_rejected(self):
        camp = self.create()
        outside = os.path.join(self.tmp, "outside.txt")
        with open(outside, "w", encoding="utf-8") as fh:
            fh.write("outside")
        self.copy_fixture()
        for rel in ("../outside.txt", outside, "state.json", "scope.json",
                    "events.jsonl", "evidence/manifest.json", "", "raw/missing.json"):
            with self.subTest(rel=rel):
                with self.assertRaises(CampaignError):
                    camp.manifest.add(rel, source="mock_engine",
                                      observed_at="2026-12-22T00:00:00Z",
                                      data_nature="synthetic_lab")
        self.assertEqual(json.loads(read_bytes(self.path("evidence/manifest.json")))["items"], [])

    def test_duplicate_add_is_idempotent_but_conflicts_raise(self):
        camp = self.create()
        self.copy_fixture()
        kw = dict(source="mock_engine", observed_at="2026-12-22T00:00:00Z",
                  data_nature="synthetic_lab")
        first = camp.manifest.add("raw/evidence.json", **kw)
        again = camp.manifest.add("raw/evidence.json", **kw)
        self.assertEqual(first, again)
        self.assertEqual(camp.manifest.verify()["checked"], 1)
        with self.assertRaises(CampaignError):
            camp.manifest.add("raw/evidence.json", source="other_engine",
                              observed_at="2026-12-22T00:00:00Z", data_nature="synthetic_lab")
        self.assertEqual(camp.manifest.verify()["checked"], 1)

    def test_manifest_replace_failure_preserves_old_manifest(self):
        camp = self.create()
        self.copy_fixture("raw/one.json")
        self.copy_fixture("raw/two.json")
        kw = dict(source="mock_engine", observed_at="2026-12-22T00:00:00Z",
                  data_nature="synthetic_lab")
        camp.manifest.add("raw/one.json", **kw)
        before = read_bytes(self.path("evidence/manifest.json"))
        real_replace = os.replace

        def boom(src, dst, *args, **kwargs):
            if str(dst).endswith("manifest.json"):
                raise OSError("injected replace failure")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(campaign.os, "replace", side_effect=boom):
            with self.assertRaises(OSError):
                camp.manifest.add("raw/two.json", **kw)
        self.assertEqual(read_bytes(self.path("evidence/manifest.json")), before)
        self.assertTrue(camp.manifest.verify()["ok"])
        self.assertEqual(camp.manifest.verify()["checked"], 1)
        self.assertEqual([n for n in os.listdir(self.path("evidence")) if n.startswith(".tmp-")], [])
        camp.manifest.add("raw/two.json", **kw)
        report = camp.manifest.verify()
        self.assertTrue(report["ok"])
        self.assertEqual(report["checked"], 2)

    def test_corrupt_manifest_rejected_and_recoverable(self):
        camp = self.create()
        good = read_bytes(self.path("evidence/manifest.json"))
        with open(self.path("evidence/manifest.json"), "wb") as fh:
            fh.write(b"{broken")
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        with self.assertRaises(CampaignError):
            camp.manifest.verify()
        with open(self.path("evidence/manifest.json"), "wb") as fh:
            fh.write(good)
        self.assertTrue(camp.manifest.verify()["ok"])
        self.assertEqual(Campaign.load(self.root).state["stage"], "intake")

    def test_symlinked_manifest_file_rejected(self):
        camp = self.create()
        backup = os.path.join(self.tmp, "manifest-backup.json")
        with open(self.path("evidence", "manifest.json"), "rb") as src, open(backup, "wb") as dst:
            dst.write(src.read())
        os.unlink(self.path("evidence", "manifest.json"))
        os.symlink(backup, self.path("evidence", "manifest.json"))
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        with self.assertRaises(CampaignError):
            camp.manifest.verify()
        self.copy_fixture()
        with self.assertRaises(CampaignError):
            camp.manifest.add("raw/evidence.json", source="mock_engine",
                              observed_at="2026-12-22T00:00:00Z", data_nature="synthetic_lab")

    def test_manifest_load_rejects_escaping_and_unnormalized_paths(self):
        camp = self.create()
        self.copy_fixture("raw/evidence.json")
        camp.manifest.add("raw/evidence.json", source="mock_engine",
                          observed_at="2026-12-22T00:00:00Z",
                          data_nature="synthetic_lab")
        manifest_path = self.path("evidence", "manifest.json")
        good = read_bytes(manifest_path)
        outside = os.path.join(self.tmp, "outside.json")
        with open(outside, "w", encoding="utf-8") as fh:
            fh.write("outside")
        bad_paths = ("../outside.json", outside, "raw/../raw/evidence.json",
                     "./raw/evidence.json", "raw//evidence.json", "raw/",
                     "raw\\evidence.json", "", " state.json", "state.json")
        for bad in bad_paths:
            doc = json.loads(good)
            doc["items"][0]["path"] = bad
            with self.subTest(bad=bad):
                with open(manifest_path, "wb") as fh:
                    fh.write(json.dumps(doc).encode("utf-8"))
                with self.assertRaises(CampaignError):
                    Campaign.load(self.root)
                with self.assertRaises(CampaignError):
                    camp.manifest.verify()
                with open(manifest_path, "wb") as fh:
                    fh.write(good)
        # 父目录是符号链接也在 load 阶段拒绝。
        sub = self.path("raw", "sub")
        os.makedirs(sub)
        with open(os.path.join(sub, "evidence.json"), "wb") as fh:
            fh.write(read_bytes(self.path("raw", "evidence.json")))
        os.symlink(sub, self.path("raw", "link"))
        doc = json.loads(good)
        doc["items"][0]["path"] = "raw/link/evidence.json"
        with open(manifest_path, "wb") as fh:
            fh.write(json.dumps(doc).encode("utf-8"))
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        with open(manifest_path, "wb") as fh:
            fh.write(good)
        self.assertTrue(Campaign.load(self.root).manifest.verify()["ok"])

    def test_symlinked_evidence_dir_rejected(self):
        camp = self.create()
        evidence_dir = self.path("evidence")
        real_dir = os.path.join(self.tmp, "real-evidence-dir")
        os.rename(evidence_dir, real_dir)
        os.symlink(real_dir, evidence_dir)
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        with self.assertRaises(CampaignError):
            camp.manifest.verify()
        os.unlink(evidence_dir)
        os.rename(real_dir, evidence_dir)
        self.assertTrue(Campaign.load(self.root).manifest.verify()["ok"])

    def test_manifest_data_nature_must_match_campaign(self):
        camp = self.create()
        self.copy_fixture("raw/evidence.json")
        kw = dict(source="mock_engine", observed_at="2026-12-22T00:00:00Z")
        with self.assertRaises(CampaignError):
            camp.manifest.add("raw/evidence.json", data_nature="observed_target", **kw)
        camp.manifest.add("raw/evidence.json", data_nature="synthetic_lab", **kw)

        manifest_path = self.path("evidence", "manifest.json")
        good = read_bytes(manifest_path)
        doc = json.loads(good)
        doc["items"][0]["data_nature"] = "observed_target"
        with open(manifest_path, "wb") as fh:
            fh.write(json.dumps(doc).encode("utf-8"))
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        with self.assertRaises(CampaignError):
            camp.manifest.verify()
        # 公开构造保持兼容：不注入期望值时不交叉校验。
        self.assertTrue(EvidenceManifest(self.root).verify()["ok"])
        with open(manifest_path, "wb") as fh:
            fh.write(good)
        loaded = Campaign.load(self.root)
        with self.assertRaises(CampaignError):
            loaded.manifest.add("raw/evidence.json", source="other_engine",
                                observed_at="2026-12-22T00:00:01Z",
                                data_nature="observed_target")


class TestWritePathSafety(CampaignCase):
    def test_state_write_refuses_symlink_destination(self):
        camp = self.create()
        backup = os.path.join(self.tmp, "state-copy.json")
        with open(backup, "wb") as fh:
            fh.write(self.state_bytes())
        os.unlink(self.path("state.json"))
        os.symlink(backup, self.path("state.json"))
        before = read_bytes(backup)
        with self.assertRaises(CampaignError):
            camp.transition("intake", "running")
        self.assertEqual(read_bytes(backup), before)
        self.assertTrue(os.path.islink(self.path("state.json")))

    def test_state_write_and_read_refuse_hardlink_alias(self):
        camp = self.create()
        alias = os.path.join(self.tmp, "state-alias.json")
        os.link(self.path("state.json"), alias)
        before = read_bytes(alias)
        with self.assertRaises(CampaignError):
            camp.transition("intake", "running")
        self.assertEqual(read_bytes(alias), before)
        self.assertEqual(json.loads(read_bytes(alias))["stage"], "intake")
        self.assertEqual(camp.state["stage"], "intake")
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)
        os.unlink(alias)
        self.assertEqual(Campaign.load(self.root).state["stage"], "intake")
        camp.transition("intake", "running")
        self.assertEqual(Campaign.load(self.root).state["status"], "running")

    def test_scope_not_object_rejected(self):
        self.create()
        with open(self.path("scope.json"), "wb") as fh:
            fh.write(b"[]")
        with self.assertRaises(CampaignError):
            Campaign.load(self.root)

    def test_create_rejects_directly_constructed_and_mutated_invalid_spec(self):
        bad_specs = [
            lambda: CampaignSpec(targets=("10.0.0.5",), profile="prod"),
            lambda: CampaignSpec(targets=("10.0.0.5",), data_nature="real"),
            lambda: CampaignSpec(targets=(), data_nature="synthetic_lab"),
            lambda: CampaignSpec(targets=("10.0.0.5",), budget={"wall_seconds": -1}),
            lambda: CampaignSpec(targets=("10.0.0.5",), budget={"wall_seconds": True}),
            lambda: CampaignSpec(targets=("a b",), data_nature="synthetic_lab"),
        ]
        for i, make in enumerate(bad_specs):
            root = os.path.join(self.tmp, f"bad-spec-{i}")
            with self.subTest(i=i):
                with self.assertRaises(CampaignError):
                    Campaign.create(root, make())
                self.assertFalse(os.path.exists(root))

        root = os.path.join(self.tmp, "bad-mutated")
        spec = CampaignSpec.from_targets(["10.0.0.5"])
        spec.budget["wall_seconds"] = -5
        with self.assertRaises(CampaignError):
            Campaign.create(root, spec)
        self.assertFalse(os.path.exists(root))
        with self.assertRaises(CampaignError):
            Campaign.create(os.path.join(self.tmp, "not-a-spec"), "not-a-spec")

    def test_load_rejects_state_stage_invariant_violations(self):
        self.create()
        good_bytes = self.state_bytes()

        def status_mismatch(doc):
            doc["status"] = "running"

        def current_stage_status_mismatch(doc):
            doc["stages"][0]["status"] = "completed"

        def prior_stage_not_done(doc):
            doc["stage"] = "recon"
            doc["status"] = "running"
            doc["stages"][1]["status"] = "running"

        def future_stage_not_pending(doc):
            doc["stages"][2]["status"] = "completed"

        def non_stop_status_with_stop_reason(doc):
            doc["stop_reason"] = "lingering"

        cases = (status_mismatch, current_stage_status_mismatch, prior_stage_not_done,
                 future_stage_not_pending, non_stop_status_with_stop_reason)
        for i, mutate in enumerate(cases):
            doc = json.loads(good_bytes)
            mutate(doc)
            with self.subTest(i=i):
                with open(self.path("state.json"), "wb") as fh:
                    fh.write(json.dumps(doc).encode("utf-8"))
                with self.assertRaises(CampaignError):
                    Campaign.load(self.root)
                with open(self.path("state.json"), "wb") as fh:
                    fh.write(good_bytes)
        self.assertEqual(Campaign.load(self.root).state["stage"], "intake")

    def test_load_rejects_stop_status_without_reason(self):
        camp = self.create()
        camp.transition("intake", "completed")
        camp.transition("recon", "blocked", reason="waf_blocked")
        good_bytes = self.state_bytes()
        good = json.loads(good_bytes)

        def empty_stage_reason(doc):
            doc["stages"][1]["reason"] = ""

        def empty_stop_reason(doc):
            doc["stop_reason"] = ""

        def mismatched_stop_reason(doc):
            doc["stop_reason"] = "other_reason"

        for i, mutate in enumerate((empty_stage_reason, empty_stop_reason,
                                    mismatched_stop_reason)):
            doc = copy.deepcopy(good)
            mutate(doc)
            with self.subTest(i=i):
                with open(self.path("state.json"), "wb") as fh:
                    fh.write(json.dumps(doc).encode("utf-8"))
                with self.assertRaises(CampaignError):
                    Campaign.load(self.root)
                with open(self.path("state.json"), "wb") as fh:
                    fh.write(good_bytes)
        self.assertEqual(Campaign.load(self.root).state["stop_reason"], "waf_blocked")


if __name__ == "__main__":
    unittest.main()
