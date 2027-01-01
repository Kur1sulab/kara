"""实验室 receipt 边界的行为测试（Task 3）。

覆盖：schema/必填字段/data_nature/source/executed/规范化哈希、路径与别名 fail-closed、
未校验 receipt 拒收、default profile 拒收且不污染案件、local-lab 只读 attach、
receipt 内容不能改变 campaign stage/targets、steps[].command 只作文本不执行、
报告引用带 receipt_id/data_nature。全部在本地临时目录里跑，不联网、不启动服务。
"""

import copy
import hashlib
import inspect
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vc import campaign as campaign_mod  # noqa: E402
from vc import receipts  # noqa: E402
from vc.campaign import Campaign, CampaignError, CampaignSpec  # noqa: E402
from vc.receipts import (  # noqa: E402
    RECEIPT_FIELDS,
    SCHEMA_RECEIPT,
    ReceiptBundle,
    ReceiptError,
    ValidationResult,
)

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "receipts")
VALID_FIXTURE = os.path.join(FIXTURES, "valid-lab-receipt.json")
INVALID_REAL_FIXTURE = os.path.join(FIXTURES, "invalid-real-receipt.json")


def canonical_hash(doc):
    """独立复刻 README 里的 canonical JSON 规则，用来校验实现的哈希定义。"""
    body = {k: v for k, v in doc.items() if k != "bundle_sha256"}
    raw = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class ReceiptCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="kara-receipt-test-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def valid_doc(self):
        return read_json(VALID_FIXTURE)

    def write_doc(self, doc, name="receipt.json"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2, sort_keys=True)
        return path

    def write_bundle(self, doc, name="receipt.json", recompute=True):
        doc = copy.deepcopy(doc)
        if recompute:
            doc["bundle_sha256"] = canonical_hash(doc)
        return self.write_doc(doc, name), doc

    def load_valid(self):
        return ReceiptBundle.load(VALID_FIXTURE)

    def make_campaign(self, profile="local-lab", name=None):
        root = os.path.join(self.tmp, name or ("campaign-" + profile))
        spec = CampaignSpec.from_targets(["127.0.0.1:18099"], profile=profile,
                                         budget={"wall_seconds": 60})
        return Campaign.create(root, spec)

    def campaign_snapshot(self, camp):
        files = ("state.json", "scope.json", "events.jsonl", "findings.json",
                 "attack-paths.json", "evidence/manifest.json")
        return {rel: read_bytes(os.path.join(camp.root, *rel.split("/"))) for rel in files}

    def assert_campaign_unchanged(self, camp, snap):
        self.assertEqual(self.campaign_snapshot(camp), snap)
        self.assertEqual(camp.state, Campaign.load(camp.root).state)


class TestFixtureContract(ReceiptCase):
    def test_valid_fixture_uses_real_canonical_hash_and_full_schema(self):
        doc = self.valid_doc()
        self.assertEqual(doc["schema"], SCHEMA_RECEIPT)
        for key in RECEIPT_FIELDS:
            self.assertIn(key, doc, key)
        self.assertEqual(doc["data_nature"], "synthetic_lab")
        self.assertEqual(doc["source"], "lab_adapter")
        self.assertIs(doc["executed"], False)
        self.assertEqual(doc["observed_at"], "2026-12-22T00:00:00Z")
        self.assertEqual(doc["host_alias"], "lab-host-01")
        self.assertEqual(doc["session_alias"], "lab-session-01")
        self.assertTrue(doc["steps"] and isinstance(doc["steps"], list))
        self.assertTrue(doc["evidence"] and isinstance(doc["evidence"], list))
        digest = doc["bundle_sha256"]
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, digest.lower())
        self.assertEqual(digest, canonical_hash(doc))

    def test_valid_fixture_validates_for_local_lab(self):
        doc = self.valid_doc()
        bundle = ReceiptBundle.load(VALID_FIXTURE)
        self.assertEqual(bundle.document, doc)
        self.assertEqual(bundle.computed_sha256, canonical_hash(doc))
        self.assertEqual(bundle.declared_sha256, doc["bundle_sha256"])
        self.assertEqual(bundle.receipt_id, "rcpt-" + doc["bundle_sha256"][:16])
        self.assertIsNone(bundle.validation)

        result = bundle.validate(profile="local-lab")
        self.assertIsInstance(result, ValidationResult)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.errors, ())
        self.assertEqual(result.receipt_id, bundle.receipt_id)
        self.assertEqual(result.profile, "local-lab")
        self.assertEqual(result.data_nature, "synthetic_lab")
        self.assertEqual(result.bundle_sha256, doc["bundle_sha256"])
        self.assertEqual(result.declared_bundle_sha256, doc["bundle_sha256"])
        self.assertIs(result.executed, False)
        self.assertIs(bundle.validation, result)

        payload = result.to_dict()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["receipt_id"], bundle.receipt_id)
        self.assertEqual(payload["data_nature"], "synthetic_lab")
        self.assertEqual(payload["errors"], [])
        self.assertEqual(payload["profile"], "local-lab")
        self.assertEqual(payload["schema"], SCHEMA_RECEIPT)

    def test_invalid_real_fixture_is_rejected_on_data_nature_alone(self):
        doc = read_json(INVALID_REAL_FIXTURE)
        self.assertEqual(doc["bundle_sha256"], canonical_hash(doc))
        self.assertEqual(doc["data_nature"], "real_target")
        bundle = ReceiptBundle.load(INVALID_REAL_FIXTURE)
        for profile in ("local-lab", "default"):
            with self.subTest(profile=profile):
                result = bundle.validate(profile=profile)
                self.assertFalse(result.ok)
                self.assertIn("bad_data_nature:real_target", result.errors)


class TestValidationRejections(ReceiptCase):
    def validate_doc(self, doc, profile="local-lab", recompute=True, name="bad.json"):
        path, _ = self.write_bundle(doc, name=name, recompute=recompute)
        return ReceiptBundle.load(path).validate(profile=profile)

    def test_every_required_field_missing_is_rejected(self):
        for field in RECEIPT_FIELDS:
            with self.subTest(field=field):
                doc = self.valid_doc()
                del doc[field]
                # 缺 hash 时保持缺失；其他字段删后重算 hash，确保失败只因缺字段。
                result = self.validate_doc(doc, recompute=(field != "bundle_sha256"))
                self.assertFalse(result.ok)
                self.assertIn(f"missing_field:{field}", result.errors)

    def test_bad_schema_and_wrong_source_or_data_nature_rejected(self):
        doc = self.valid_doc()
        doc["schema"] = "kara.lab-receipt/v2"
        result = self.validate_doc(doc)
        self.assertIn("bad_schema:kara.lab-receipt/v2", result.errors)

        doc = self.valid_doc()
        doc["data_nature"] = "observed_target"
        result = self.validate_doc(doc)
        self.assertIn("bad_data_nature:observed_target", result.errors)

        doc = self.valid_doc()
        doc["source"] = "manual_capture"
        result = self.validate_doc(doc)
        self.assertIn("bad_source:manual_capture", result.errors)

    def test_hash_format_mismatch_and_tamper_rejected(self):
        doc = self.valid_doc()
        result = self.validate_doc(doc, recompute=False)
        self.assertTrue(result.ok, result.errors)

        # 格式不对
        doc = self.valid_doc()
        doc["bundle_sha256"] = "abc123"
        result = self.validate_doc(doc, recompute=False)
        self.assertIn("bad_bundle_sha256", result.errors)

        # 大写/非 hex 不接受
        doc = self.valid_doc()
        doc["bundle_sha256"] = "A" * 64
        result = self.validate_doc(doc, recompute=False)
        self.assertIn("bad_bundle_sha256", result.errors)

        # 内容改了但 hash 没更新
        doc = self.valid_doc()
        doc["steps"][0]["output"] = "root"
        result = self.validate_doc(doc, recompute=False)
        self.assertIn("bundle_sha256_mismatch", result.errors)

        # 只改 hash 本身
        doc = self.valid_doc()
        doc["bundle_sha256"] = "0" * 64
        result = self.validate_doc(doc, recompute=False)
        self.assertIn("bundle_sha256_mismatch", result.errors)

    def test_executed_must_be_literal_false(self):
        for bad in (True, 0, 1, "false", None):
            with self.subTest(bad=bad):
                doc = self.valid_doc()
                doc["executed"] = bad
                result = self.validate_doc(doc)
                self.assertFalse(result.ok)
                self.assertTrue(
                    any(e.startswith("executed_not_false:") for e in result.errors),
                    result.errors)

    def test_unknown_semantic_fields_rejected_and_never_applied(self):
        for field, value in (("targets", ["10.0.0.1"]), ("stage", "report"),
                             ("next_stage", "report"), ("exec", "whoami")):
            with self.subTest(field=field):
                doc = self.valid_doc()
                doc[field] = value
                result = self.validate_doc(doc)
                self.assertFalse(result.ok)
                self.assertIn(f"unknown_field:{field}", result.errors)
                if field == "exec":
                    self.assertIn("executable_field:exec", result.errors)
                if field in ("targets", "stage", "next_stage"):
                    self.assertIn(f"semantic_field:{field}", result.errors)

    def test_step_and_evidence_unknown_or_executable_fields_rejected(self):
        doc = self.valid_doc()
        doc["steps"][0]["run"] = "rm -rf /"
        result = self.validate_doc(doc)
        self.assertIn("step_0_unknown_field:run", result.errors)
        self.assertIn("step_0_executable_field:run", result.errors)

        doc = self.valid_doc()
        doc["steps"][1]["argv"] = ["sh", "-c", "id"]
        result = self.validate_doc(doc)
        self.assertIn("step_1_unknown_field:argv", result.errors)
        self.assertIn("step_1_executable_field:argv", result.errors)

        doc = self.valid_doc()
        doc["evidence"][0]["callback"] = "http://127.0.0.1/x"
        result = self.validate_doc(doc)
        self.assertIn("evidence_0_unknown_field:callback", result.errors)
        self.assertIn("evidence_0_executable_field:callback", result.errors)

    def test_step_command_is_text_only_and_shape_checked(self):
        for bad in ("", "   ", 123, None, "a\x00b", "x" * 4097):
            with self.subTest(bad=bad):
                doc = self.valid_doc()
                doc["steps"][0]["command"] = bad
                result = self.validate_doc(doc)
                self.assertIn("step_0_bad_command", result.errors)
        doc = self.valid_doc()
        doc["steps"][0]["description"] = 7
        result = self.validate_doc(doc)
        self.assertIn("step_0_bad_field:description", result.errors)
        doc = self.valid_doc()
        doc["steps"] = {"command": "whoami"}
        result = self.validate_doc(doc)
        self.assertIn("bad_steps", result.errors)
        doc = self.valid_doc()
        doc["steps"] = ["whoami"]
        result = self.validate_doc(doc)
        self.assertIn("step_0_not_object", result.errors)

    def test_evidence_shape_ids_and_types_checked(self):
        doc = self.valid_doc()
        doc["evidence"][1]["id"] = doc["evidence"][0]["id"]
        result = self.validate_doc(doc)
        self.assertIn("evidence_duplicate_id:ev-session-01", result.errors)

        doc = self.valid_doc()
        del doc["evidence"][0]["summary"]
        result = self.validate_doc(doc)
        self.assertIn("evidence_0_missing_field:summary", result.errors)

        doc = self.valid_doc()
        doc["evidence"][0]["summary"] = ""
        result = self.validate_doc(doc)
        self.assertIn("evidence_0_bad_field:summary", result.errors)

        doc = self.valid_doc()
        doc["evidence"] = "none"
        result = self.validate_doc(doc)
        self.assertIn("bad_evidence", result.errors)

        doc = self.valid_doc()
        doc["evidence"] = [7]
        result = self.validate_doc(doc)
        self.assertIn("evidence_0_not_object", result.errors)

    def test_alias_and_timestamp_fields_checked(self):
        for field in ("host_alias", "session_alias"):
            for bad in ("", "   ", "has space", "a\tb", 5):
                with self.subTest(field=field, bad=bad):
                    doc = self.valid_doc()
                    doc[field] = bad
                    result = self.validate_doc(doc)
                    self.assertIn(f"bad_{field}", result.errors)
        for bad in ("", "yesterday", 123, "2026-12-22 00:00:00"):
            with self.subTest(bad=bad):
                doc = self.valid_doc()
                doc["observed_at"] = bad
                result = self.validate_doc(doc)
                self.assertIn("bad_observed_at", result.errors)
        doc = self.valid_doc()
        doc["observed_at"] = "2026-12-22T00:00:00+08:00"
        self.assertTrue(self.validate_doc(doc).ok)

    def test_default_profile_rejects_valid_receipt_and_unknown_profile_raises(self):
        bundle = self.load_valid()
        result = bundle.validate(profile="default")
        self.assertFalse(result.ok)
        self.assertIn("profile_rejects_lab_receipt:default", result.errors)
        self.assertFalse(bundle.validation.ok)
        # 之后再用 local-lab 校验可以通过（校验结果以最后一次为准）
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        for bad in ("prod", "", None):
            with self.subTest(profile=bad):
                with self.assertRaises(ReceiptError):
                    bundle.validate(profile=bad)

    def test_multiple_errors_are_all_reported(self):
        doc = self.valid_doc()
        doc["schema"] = "nope"
        doc["executed"] = True
        doc["host_alias"] = ""
        result = self.validate_doc(doc)
        self.assertFalse(result.ok)
        codes = set(result.errors)
        self.assertIn("bad_schema:nope", codes)
        self.assertIn("executed_not_false:True", codes)
        self.assertIn("bad_host_alias", codes)


class TestLoadPathSafety(ReceiptCase):
    def test_missing_directory_symlink_hardlink_rejected(self):
        with self.assertRaises(ReceiptError):
            ReceiptBundle.load(os.path.join(self.tmp, "missing.json"))
        with self.assertRaises(ReceiptError):
            ReceiptBundle.load(self.tmp)

        link = os.path.join(self.tmp, "link.json")
        os.symlink(VALID_FIXTURE, link)
        with self.assertRaises(ReceiptError):
            ReceiptBundle.load(link)

        real = os.path.join(self.tmp, "real.json")
        with open(real, "wb") as fh:
            fh.write(read_bytes(VALID_FIXTURE))
        hard = os.path.join(self.tmp, "hard.json")
        os.link(real, hard)
        for path in (real, hard):
            with self.subTest(path=path):
                with self.assertRaises(ReceiptError):
                    ReceiptBundle.load(path)
        os.unlink(hard)
        self.assertTrue(ReceiptBundle.load(real).validate(profile="local-lab").ok)

    def test_bad_json_non_object_nan_and_duplicate_keys_rejected(self):
        cases = {
            "broken.json": "{not json",
            "array.json": "[]",
            "nan.json": '{"schema": "kara.lab-receipt/v1", "n": NaN}',
            "dup.json": ('{"schema": "kara.lab-receipt/v1", "executed": false,'
                         ' "executed": true}'),
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                path = os.path.join(self.tmp, name)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                with self.assertRaises(ReceiptError):
                    ReceiptBundle.load(path)

    def test_loaded_bundle_is_immutable_snapshot(self):
        path = self.write_doc(self.valid_doc(), name="snapshot.json")
        # write_doc 不改 hash：valid_doc 原 hash 对同样内容有效
        bundle = ReceiptBundle.load(path)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('{"schema": "tampered-after-load"}')
        self.assertEqual(bundle.document, self.valid_doc())
        exported = bundle.document
        exported["executed"] = True
        exported["data_nature"] = "real_target"
        self.assertEqual(bundle.document["executed"], False)
        self.assertEqual(bundle.document["data_nature"], "synthetic_lab")
        self.assertTrue(bundle.validate(profile="local-lab").ok)


class TestAttachBoundary(ReceiptCase):
    def test_attach_after_validation_succeeds_local_lab(self):
        camp = self.make_campaign("local-lab")
        before = self.campaign_snapshot(camp)
        bundle = self.load_valid()
        with self.assertRaises(ReceiptError):
            bundle.attach(camp)
        self.assert_campaign_unchanged(camp, before)

        bundle.validate(profile="default")
        with self.assertRaises(ReceiptError):
            bundle.attach(camp)
        self.assert_campaign_unchanged(camp, before)

    def test_default_profile_rejects_valid_receipt_without_mutation(self):
        camp = self.make_campaign("default")
        before = self.campaign_snapshot(camp)
        state_before = copy.deepcopy(camp.state)
        bundle = self.load_valid()
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        with self.assertRaises(ReceiptError):
            bundle.attach(camp)
        self.assert_campaign_unchanged(camp, before)
        self.assertEqual(camp.state, state_before)
        self.assertEqual(os.listdir(os.path.join(camp.root, "receipts")), [])
        self.assertEqual(Campaign.load(camp.root).state, state_before)

    def test_local_lab_attach_writes_copy_and_returns_receipt_record(self):
        camp = self.make_campaign("local-lab")
        before = self.campaign_snapshot(camp)
        state_before = copy.deepcopy(camp.state)
        doc = self.valid_doc()
        bundle = self.load_valid()
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        records = bundle.attach(camp)
        self.assertIsInstance(records, list)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["receipt_id"], bundle.receipt_id)
        self.assertEqual(rec["data_nature"], "synthetic_lab")
        self.assertEqual(rec["source"], "lab_adapter")
        self.assertEqual(rec["bundle_sha256"], doc["bundle_sha256"])
        self.assertIs(rec["executed"], False)
        self.assertEqual(rec["observed_at"], doc["observed_at"])
        self.assertEqual(rec["host_alias"], doc["host_alias"])
        self.assertEqual(rec["session_alias"], doc["session_alias"])
        self.assertEqual(rec["step_count"], len(doc["steps"]))
        self.assertEqual(rec["evidence_count"], len(doc["evidence"]))
        self.assertEqual(rec["receipt_path"], "receipts/%s.json" % bundle.receipt_id)
        self.assertIn("synthetic_lab", rec["label"])
        self.assertIn("非真实", rec["label"])

        copy_path = os.path.join(camp.root, "receipts", bundle.receipt_id + ".json")
        self.assertTrue(os.path.isfile(copy_path))
        st = os.lstat(copy_path)
        self.assertTrue(stat.S_ISREG(st.st_mode))
        self.assertFalse(os.path.islink(copy_path))
        self.assertEqual(st.st_nlink, 1)
        copied = read_json(copy_path)
        self.assertEqual(canonical_hash(copied), doc["bundle_sha256"])
        self.assertIs(copied["executed"], False)
        self.assertEqual(copied["data_nature"], "synthetic_lab")

        index = read_json(os.path.join(camp.root, "receipts", "index.json"))
        self.assertEqual(index["schema"], receipts.SCHEMA_RECEIPT_INDEX)
        self.assertEqual(index["items"], records)

        # receipt 不能改 campaign 的 stage/targets/事件
        self.assert_campaign_unchanged(camp, before)
        self.assertEqual(camp.state, state_before)
        self.assertEqual(camp.state["stage"], "intake")
        self.assertEqual(camp.state["targets"], ["127.0.0.1:18099"])
        loaded = Campaign.load(camp.root)
        self.assertEqual(loaded.state, state_before)

    def test_attach_is_idempotent_and_detects_copy_tamper(self):
        camp = self.make_campaign("local-lab")
        bundle = self.load_valid()
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        first = bundle.attach(camp)
        copy_path = os.path.join(camp.root, "receipts", bundle.receipt_id + ".json")
        copy_bytes = read_bytes(copy_path)
        index_path = os.path.join(camp.root, "receipts", "index.json")
        index_bytes = read_bytes(index_path)

        second = bundle.attach(camp)
        self.assertEqual(second, first)
        self.assertEqual(read_bytes(copy_path), copy_bytes)
        self.assertEqual(read_bytes(index_path), index_bytes)
        self.assertEqual(len(read_json(index_path)["items"]), 1)

        again = ReceiptBundle.load(VALID_FIXTURE)
        self.assertTrue(again.validate(profile="local-lab").ok)
        third = again.attach(camp)
        self.assertEqual(third, first)
        self.assertEqual(len(read_json(index_path)["items"]), 1)

        # 改写案件里的副本（保留旧 hash 声明）后，再 attach 必须冲突失败
        tampered = copy.deepcopy(self.valid_doc())
        tampered["steps"][0]["output"] = "tampered"
        with open(copy_path, "w", encoding="utf-8") as fh:
            json.dump(tampered, fh)
        with self.assertRaises(ReceiptError):
            again.attach(camp)
        self.assertEqual(read_bytes(index_path), index_bytes)

    def test_attach_refuses_symlink_hardlink_destination_and_recovers(self):
        doc = self.valid_doc()
        receipt_id = "rcpt-" + doc["bundle_sha256"][:16]
        outside = os.path.join(self.tmp, "outside.json")
        with open(outside, "w", encoding="utf-8") as fh:
            fh.write("outside-do-not-touch")
        outside_bytes = read_bytes(outside)

        camp = self.make_campaign("local-lab")
        dest = os.path.join(camp.root, "receipts", receipt_id + ".json")
        os.symlink(outside, dest)
        bundle = self.load_valid()
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        with self.assertRaises(ReceiptError):
            bundle.attach(camp)
        self.assertEqual(read_bytes(outside), outside_bytes)
        self.assertFalse(os.path.exists(os.path.join(camp.root, "receipts", "index.json")))

        os.unlink(dest)
        os.link(outside, dest)
        with self.assertRaises(ReceiptError):
            bundle.attach(camp)
        self.assertEqual(read_bytes(outside), outside_bytes)
        self.assertFalse(os.path.exists(os.path.join(camp.root, "receipts", "index.json")))
        os.unlink(dest)

        records = bundle.attach(camp)
        self.assertEqual(len(records), 1)
        self.assertFalse(os.path.islink(dest))
        self.assertEqual(os.lstat(dest).st_nlink, 1)
        self.assertEqual(canonical_hash(read_json(dest)), doc["bundle_sha256"])

    def test_attach_refuses_input_output_alias(self):
        camp = self.make_campaign("local-lab")
        bundle = self.load_valid()
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        records = bundle.attach(camp)
        dest = os.path.join(camp.root, "receipts", records[0]["receipt_id"] + ".json")
        alias = ReceiptBundle.load(dest)
        self.assertTrue(alias.validate(profile="local-lab").ok)
        before = self.campaign_snapshot(camp)
        with self.assertRaises(ReceiptError):
            alias.attach(camp)
        self.assert_campaign_unchanged(camp, before)

    def test_receipt_content_cannot_change_stage_or_targets(self):
        doc = self.valid_doc()
        doc["targets"] = ["10.9.9.9"]
        doc["stage"] = "report"
        path, _ = self.write_bundle(doc, name="override.json")
        bundle = ReceiptBundle.load(path)
        result = bundle.validate(profile="local-lab")
        self.assertFalse(result.ok)
        self.assertIn("unknown_field:targets", result.errors)
        self.assertIn("unknown_field:stage", result.errors)

        camp = self.make_campaign("local-lab")
        before = self.campaign_snapshot(camp)
        with self.assertRaises(ReceiptError):
            bundle.attach(camp)
        self.assert_campaign_unchanged(camp, before)

        good = self.load_valid()
        self.assertTrue(good.validate(profile="local-lab").ok)
        good.attach(camp)
        self.assertEqual(camp.state["targets"], ["127.0.0.1:18099"])
        self.assertEqual(camp.state["stage"], "intake")
        self.assertEqual(camp.state["profile"], "local-lab")

    def test_attach_failure_on_index_replace_preserves_state_and_recovers(self):
        camp = self.make_campaign("local-lab")
        before = self.campaign_snapshot(camp)
        bundle = self.load_valid()
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        real_replace = os.replace

        def boom(src, dst, *args, **kwargs):
            if str(dst).endswith("index.json"):
                raise OSError("injected replace failure")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(campaign_mod.os, "replace", side_effect=boom):
            with self.assertRaises(OSError):
                bundle.attach(camp)
        state_after = read_bytes(os.path.join(camp.root, "state.json"))
        self.assertEqual(state_after, before["state.json"])
        self.assertFalse(os.path.exists(os.path.join(camp.root, "receipts", "index.json")))
        records = bundle.attach(camp)
        self.assertEqual(len(records), 1)
        index = read_json(os.path.join(camp.root, "receipts", "index.json"))
        self.assertEqual(index["items"], records)
        self.assertEqual(read_bytes(os.path.join(camp.root, "state.json")), state_after)

    def test_steps_command_is_never_executed(self):
        marker = os.path.join(self.tmp, "receipt-command-marker")
        doc = self.valid_doc()
        doc["steps"][0]["command"] = "touch " + marker
        doc["steps"][0]["description"] = "descriptive text only"
        path, _ = self.write_bundle(doc, name="marker.json")
        bundle = ReceiptBundle.load(path)
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        camp = self.make_campaign("local-lab")
        records = bundle.attach(camp)
        self.assertEqual(records[0]["step_count"], 2)
        self.assertFalse(os.path.exists(marker))

        source = inspect.getsource(receipts)
        for forbidden in ("subprocess", "Popen", "os.system", "os.popen", "socket"):
            self.assertNotIn(forbidden, source)

    def test_attach_refuses_symlinked_receipts_dir(self):
        camp = self.make_campaign("local-lab")
        receipts_dir = os.path.join(camp.root, "receipts")
        os.rmdir(receipts_dir)
        outside = os.path.join(self.tmp, "outside-receipts")
        os.makedirs(outside)
        os.symlink(outside, receipts_dir)
        before = self.campaign_snapshot(camp)
        bundle = self.load_valid()
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        with self.assertRaises(ReceiptError):
            bundle.attach(camp)
        self.assertEqual(os.listdir(outside), [])
        self.assert_campaign_unchanged(camp, before)

    def test_attach_rejects_corrupt_index_without_partial_copy(self):
        camp = self.make_campaign("local-lab")
        before = self.campaign_snapshot(camp)
        index_path = os.path.join(camp.root, "receipts", "index.json")
        with open(index_path, "w", encoding="utf-8") as fh:
            fh.write("{broken")
        bundle = self.load_valid()
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        with self.assertRaises(ReceiptError):
            bundle.attach(camp)
        self.assert_campaign_unchanged(camp, before)
        dest = os.path.join(camp.root, "receipts", bundle.receipt_id + ".json")
        self.assertFalse(os.path.exists(dest))
        os.unlink(index_path)
        self.assertEqual(len(bundle.attach(camp)), 1)

    def test_report_references_carry_receipt_id_and_data_nature(self):
        camp = self.make_campaign("local-lab")
        bundle = self.load_valid()
        self.assertTrue(bundle.validate(profile="local-lab").ok)
        records = bundle.attach(camp)
        refs = receipts.report_references(records)
        self.assertEqual(len(refs), 1)
        ref = refs[0]
        self.assertEqual(ref["receipt_id"], bundle.receipt_id)
        self.assertEqual(ref["data_nature"], "synthetic_lab")
        self.assertEqual(ref["source"], "lab_adapter")
        self.assertEqual(ref["bundle_sha256"], self.valid_doc()["bundle_sha256"])
        self.assertIs(ref["executed"], False)
        self.assertIn("synthetic_lab", ref["label"])
        self.assertIn("非真实", ref["label"])

        section = receipts.render_receipt_section(records)
        self.assertIn(bundle.receipt_id, section)
        self.assertIn("synthetic_lab", section)
        self.assertIn("data_nature=synthetic_lab", section)
        self.assertIn("executed=false", section)
        self.assertIn("非真实", section)

        empty = receipts.render_receipt_section([])
        self.assertIn("synthetic_lab", empty)
        self.assertIn("无", empty)

        with self.assertRaises(ReceiptError):
            receipts.report_references([{"data_nature": "synthetic_lab"}])


class TestCampaignReceiptAdapter(ReceiptCase):
    def test_adapter_validates_drops_and_is_resume_safe(self):
        camp = self.make_campaign("local-lab")
        receipts_dir = os.path.join(camp.root, "receipts")
        input_path = os.path.join(receipts_dir, "lab-input.json")
        with open(input_path, "wb") as fh:
            fh.write(read_bytes(VALID_FIXTURE))
        before = self.campaign_snapshot(camp)
        out = receipts.validate_campaign_receipts(
            campaign_dir=camp.root, receipts_dir=receipts_dir, profile="local-lab")
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["accepted"], 1)
        expected_id = self.load_valid().receipt_id
        self.assertEqual(out["receipt_ids"], [expected_id])
        self.assertEqual(len(out["references"]), 1)
        self.assertEqual(out["references"][0]["receipt_id"], expected_id)
        self.assertEqual(out["references"][0]["data_nature"], "synthetic_lab")
        self.assertIs(out["references"][0]["executed"], False)
        self.assertEqual(read_bytes(os.path.join(camp.root, "state.json")), before["state.json"])
        self.assertTrue(os.path.isfile(os.path.join(receipts_dir, expected_id + ".json")))
        index = read_json(os.path.join(receipts_dir, "index.json"))
        self.assertEqual(len(index["items"]), 1)

        again = receipts.validate_campaign_receipts(
            campaign_dir=camp.root, receipts_dir=receipts_dir, profile="local-lab")
        self.assertTrue(again["ok"], again)
        self.assertEqual(again["accepted"], 1)
        self.assertEqual(again["receipt_ids"], [expected_id])
        self.assertEqual(len(read_json(os.path.join(receipts_dir, "index.json"))["items"]), 1)

    def test_adapter_rejects_default_and_bad_batches_without_mutation(self):
        camp = self.make_campaign("default")
        receipts_dir = os.path.join(camp.root, "receipts")
        with open(os.path.join(receipts_dir, "lab-input.json"), "wb") as fh:
            fh.write(read_bytes(VALID_FIXTURE))
        before = self.campaign_snapshot(camp)
        out = receipts.validate_campaign_receipts(
            campaign_dir=camp.root, receipts_dir=receipts_dir, profile="default")
        self.assertFalse(out["ok"])
        self.assertEqual(out["accepted"], 0)
        self.assert_campaign_unchanged(camp, before)
        self.assertEqual(os.listdir(receipts_dir), ["lab-input.json"])

        camp2 = self.make_campaign("local-lab", name="campaign-mixed")
        dir2 = os.path.join(camp2.root, "receipts")
        with open(os.path.join(dir2, "good.json"), "wb") as fh:
            fh.write(read_bytes(VALID_FIXTURE))
        with open(os.path.join(dir2, "bad.json"), "wb") as fh:
            fh.write(read_bytes(INVALID_REAL_FIXTURE))
        before2 = self.campaign_snapshot(camp2)
        out2 = receipts.validate_campaign_receipts(
            campaign_dir=camp2.root, receipts_dir=dir2, profile="local-lab")
        self.assertFalse(out2["ok"])
        self.assertEqual(out2["accepted"], 0)
        self.assertTrue(out2["errors"])
        self.assertEqual(sorted(os.listdir(dir2)), ["bad.json", "good.json"])
        self.assert_campaign_unchanged(camp2, before2)

        with self.assertRaises(ReceiptError):
            receipts.validate_campaign_receipts(
                campaign_dir=camp2.root,
                receipts_dir=os.path.join(self.tmp, "not-the-campaign-receipts"),
                profile="local-lab")
        with self.assertRaises(ReceiptError):
            receipts.validate_campaign_receipts(
                campaign_dir=camp2.root, receipts_dir=dir2, profile="prod")

    def test_adapter_reports_no_receipts_and_rejects_symlinked_dir(self):
        camp = self.make_campaign("local-lab", name="campaign-empty")
        receipts_dir = os.path.join(camp.root, "receipts")
        before = self.campaign_snapshot(camp)
        out = receipts.validate_campaign_receipts(
            campaign_dir=camp.root, receipts_dir=receipts_dir, profile="local-lab")
        self.assertFalse(out["ok"])
        self.assertEqual(out["accepted"], 0)
        self.assertIn("no_receipts", out["errors"])
        self.assert_campaign_unchanged(camp, before)

        camp2 = self.make_campaign("local-lab", name="campaign-linkdir")
        dir2 = os.path.join(camp2.root, "receipts")
        os.rmdir(dir2)
        outside = os.path.join(self.tmp, "outside-adapter")
        os.makedirs(outside)
        os.symlink(outside, dir2)
        with self.assertRaises(ReceiptError):
            receipts.validate_campaign_receipts(
                campaign_dir=camp2.root, receipts_dir=dir2, profile="local-lab")


if __name__ == "__main__":
    unittest.main()
