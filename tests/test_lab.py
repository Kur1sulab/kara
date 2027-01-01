"""Kara 红队靶场 adapter：契约拒绝、loopback 执行、证据写入。"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import time
import unittest
import urllib.parse
import urllib.request
from unittest import mock

from vc import lab
from vc.campaign import Campaign, CampaignSpec


def make_plan(**overrides):
    doc = {
        "schema": "kara.lab-plan/v1",
        "data_nature": "synthetic_lab",
        "source": "kara-lab-adapter",
        "plan_id": "lab-chain-20261222",
        "targets": ["http://127.0.0.1:18099"],
        "steps": [
            {"kind": "request", "name": "首页", "url": "http://127.0.0.1:18099/", "method": "GET"},
            {"kind": "login", "name": "登录", "url": "http://127.0.0.1:18099/login",
             "user": "alice", "password": "Alice@2026"},
            {"kind": "idor", "name": "越权", "url": "http://127.0.0.1:18099/api/order?id={v}",
             "own": "1", "ids": ["2"]},
            {"kind": "logic", "name": "负数", "url": "http://127.0.0.1:18099/api/price",
             "method": "POST", "body": "amount={v}", "param": "amount", "normal": "1"},
        ],
    }
    doc.update(overrides)
    body = {k: v for k, v in doc.items() if k != "plan_sha256"}
    doc["plan_sha256"] = hashlib.sha256(
        (json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                   allow_nan=False) + "\n").encode("utf-8")
    ).hexdigest()
    return doc


class FakeProber:
    last_kwargs = {}

    def __init__(self, *args, **kwargs):
        FakeProber.last_kwargs = dict(kwargs)
        self.calls = 0
        self.failures = 0

    def available(self):
        return True

    def __call__(self, req):
        self.calls += 1
        url = req["url"]
        method = req.get("method", "GET")
        if "/ssrf" in url:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            callback = (query.get("u") or [""])[0]
            if callback:
                urllib.request.urlopen(callback, timeout=2).read()
            return {"status": 200, "headers": {}, "body": "fetched:200",
                    "url": url, "error": ""}
        if url.endswith("/login") and method == "POST":
            return {"status": 200, "headers": {"Set-Cookie": "KARA_SID=alice; Path=/"},
                    "body": '{"ok":true}', "url": url, "error": ""}
        if "/api/order?id=" in url:
            oid = url.rsplit("=", 1)[1]
            body = '{"id":%s,"owner":"%s"}' % (oid, "alice" if oid == "1" else "bob")
            return {"status": 200, "headers": {}, "body": body, "url": url, "error": ""}
        if url.endswith("/api/price"):
            body = '{"ok":true,"accepted":-1}' if "-1" in req.get("body", "") else '{"ok":true}'
            return {"status": 200, "headers": {}, "body": body, "url": url, "error": ""}
        return {"status": 200, "headers": {}, "body": "lab ok", "url": url, "error": ""}

    def close(self):
        return None


class UnavailableProber(FakeProber):
    def available(self):
        return False


class TestLabPlanContract(unittest.TestCase):
    def test_valid_plan_loads(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "plan.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(make_plan(), fh, ensure_ascii=False)
            loaded = lab.load_lab_plan(path)
            self.assertEqual(loaded["doc"]["schema"], "kara.lab-plan/v1")
            self.assertEqual(loaded["doc"]["data_nature"], "synthetic_lab")

    def test_rejects_bad_hash(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "plan.json")
            doc = make_plan(plan_id="lab-bad-hash")
            doc["plan_sha256"] = "0" * 64
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            with self.assertRaises(ValueError):
                lab.load_lab_plan(path)

    def test_rejects_non_loopback_and_forbidden_fields(self):
        for overrides in (
            {"targets": ["https://example.com"]},
            {"steps": [{"kind": "request", "name": "x", "url": "http://127.0.0.1:18099/",
                        "method": "GET", "command": "id"}]},
            {"data_nature": "real_target"},
        ):
            with self.subTest(overrides=overrides), tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "plan.json")
                doc = make_plan(**overrides)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(doc, fh, ensure_ascii=False)
                with self.assertRaises(ValueError):
                    lab.load_lab_plan(path)

    def test_run_and_write_results_are_synthetic(self):
        with tempfile.TemporaryDirectory() as td:
            plan_path = os.path.join(td, "plan.json")
            with open(plan_path, "w", encoding="utf-8") as fh:
                json.dump(make_plan(), fh, ensure_ascii=False)
            plan = lab.load_lab_plan(plan_path)
            campaign = Campaign.create(os.path.join(td, "campaign"),
                                       CampaignSpec.from_targets(
                                           ["http://127.0.0.1:18099"],
                                           profile="local-lab", data_nature="synthetic_lab"))
            with mock.patch.object(lab, "EngineProber", FakeProber):
                results = lab.run_lab_plan(plan, campaign=campaign, engine="fake", timeout=3)
            self.assertIs(FakeProber.last_kwargs.get("follow_redirects"), False)
            self.assertEqual(results["data_nature"], "synthetic_lab")
            self.assertEqual(results["stats"]["steps"], 4)
            self.assertEqual(len(results["findings"]), 4)
            self.assertTrue(all(row["lab_plan"] for row in results["findings"]))
            out = lab.write_lab_results(campaign, results)
            self.assertTrue(os.path.isfile(out))
            verified = campaign.manifest.verify()
            self.assertTrue(verified["ok"], verified)
            self.assertEqual(verified["checked"], 1)

    def test_ssrf_auto_callback_is_confirmed_and_oob_is_manifested(self):
        with tempfile.TemporaryDirectory() as td:
            plan_path = os.path.join(td, "plan.json")
            with open(plan_path, "w", encoding="utf-8") as fh:
                json.dump(make_plan(steps=[
                    {"kind": "ssrf", "name": "SSRF 回连", "url": "http://127.0.0.1:18099/ssrf",
                     "param": "u", "callback": "auto", "callback_path": "/cb"},
                ]), fh, ensure_ascii=False)
            plan = lab.load_lab_plan(plan_path)
            campaign = Campaign.create(os.path.join(td, "campaign"),
                                       CampaignSpec.from_targets(
                                           ["http://127.0.0.1:18099"],
                                           profile="local-lab", data_nature="synthetic_lab"))
            with mock.patch.object(lab, "EngineProber", FakeProber):
                results = lab.run_lab_plan(plan, campaign=campaign, engine="fake", timeout=3)
            self.assertEqual(results["findings"][0]["state"], "verified")
            self.assertEqual(results["findings"][0]["reason"], "lab_confirmed")
            self.assertEqual(results["findings"][0]["evidence_ids"],
                             ["ev-lab-lab-chain-20261222-0001"])
            self.assertEqual(results["oob_hits_path"], "evidence/oob-hits.jsonl")
            out = lab.write_lab_results(campaign, results)
            self.assertTrue(os.path.isfile(out))
            verified = campaign.manifest.verify()
            self.assertTrue(verified["ok"], verified)
            self.assertEqual(verified["checked"], 2)

    def test_cve_summary_confirmation_becomes_verified_finding(self):
        with tempfile.TemporaryDirectory() as td:
            plan_path = os.path.join(td, "plan.json")
            with open(plan_path, "w", encoding="utf-8") as fh:
                json.dump(make_plan(steps=[
                    {"kind": "cve", "name": "CVE 验证", "url": "http://127.0.0.1:18099/",
                     "product": "apache_httpd", "version": "2.4.49"},
                ]), fh, ensure_ascii=False)
            plan = lab.load_lab_plan(plan_path)
            campaign = Campaign.create(os.path.join(td, "campaign"),
                                       CampaignSpec.from_targets(
                                           ["http://127.0.0.1:18099"],
                                           profile="local-lab", data_nature="synthetic_lab"))
            with (
                mock.patch.object(lab, "EngineProber", FakeProber),
                mock.patch("vc.cveverify.run", return_value={
                     "matched": 1,
                     "summary": {"confirmed": 1, "not_vulnerable": 0,
                                  "blocked": 0, "inconclusive": 0, "unverifiable": 0},
                     "results": [{"verdict": "confirmed", "level": "L2", "severity": "high"}],
                }),
            ):
                results = lab.run_lab_plan(plan, campaign=campaign, engine="fake", timeout=3)
            self.assertEqual(results["findings"][0]["state"], "verified")
            self.assertEqual(results["findings"][0]["reason"], "lab_confirmed")
            self.assertEqual(results["findings"][0]["sev"], "high")

    def test_rejects_step_shapes_and_out_of_scope_step(self):
        invalid_steps = [
            {"kind": "request", "name": "x", "url": "http://127.0.0.1:18099/",
             "headers": ["bad"]},
            {"kind": "login", "name": "x", "url": "http://127.0.0.1:18099/login",
             "user": "u", "password": "p", "mode": "digest"},
            {"kind": "idor", "name": "x", "url": "http://127.0.0.1:18099/api?id=1",
             "own": "1", "ids": ["2"]},
            {"kind": "logic", "name": "x", "url": "http://127.0.0.1:18099/api",
             "method": "DELETE", "body": "amount={v}", "param": "amount"},
            {"kind": "logic", "name": "x", "url": "http://127.0.0.1:18099/api",
             "method": "POST", "body": "amount=1", "param": "amount"},
            {"kind": "cve", "name": "x", "url": "http://127.0.0.1:18099/",
             "rules": 123},
        ]
        for step in invalid_steps:
            with self.subTest(step=step), tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "plan.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(make_plan(steps=[step]), fh, ensure_ascii=False)
                with self.assertRaises(ValueError):
                    lab.load_lab_plan(path)
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "plan.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(make_plan(steps=[
                    {"kind": "request", "name": "x", "url": "http://127.0.0.1:18100/"},
                ]), fh, ensure_ascii=False)
            plan = lab.load_lab_plan(path)
            with self.assertRaises(ValueError):
                lab.validate_plan_targets(plan, ["http://127.0.0.1:18099"])

    def test_write_lab_results_is_idempotent_on_resume(self):
        with tempfile.TemporaryDirectory() as td:
            plan_path = os.path.join(td, "plan.json")
            with open(plan_path, "w", encoding="utf-8") as fh:
                json.dump(make_plan(), fh, ensure_ascii=False)
            plan = lab.load_lab_plan(plan_path)
            campaign = Campaign.create(os.path.join(td, "campaign"),
                                       CampaignSpec.from_targets(
                                           ["http://127.0.0.1:18099"],
                                           profile="local-lab", data_nature="synthetic_lab"))
            with mock.patch.object(lab, "EngineProber", FakeProber):
                results = lab.run_lab_plan(plan, campaign=campaign, engine="fake", timeout=3)
            lab.write_lab_results(campaign, results)
            lab.write_lab_results(campaign, results)
            checked = campaign.manifest.verify()
            self.assertTrue(checked["ok"], checked)
            self.assertEqual(checked["checked"], 1)

    def test_missing_replay_and_exhausted_deadline_stop_lab(self):
        with tempfile.TemporaryDirectory() as td:
            plan_path = os.path.join(td, "plan.json")
            with open(plan_path, "w", encoding="utf-8") as fh:
                json.dump(make_plan(), fh, ensure_ascii=False)
            plan = lab.load_lab_plan(plan_path)
            campaign = Campaign.create(os.path.join(td, "campaign"),
                                       CampaignSpec.from_targets(
                                           ["http://127.0.0.1:18099"],
                                           profile="local-lab", data_nature="synthetic_lab"))
            with mock.patch.object(lab, "EngineProber", UnavailableProber):
                with self.assertRaises(ValueError):
                    lab.run_lab_plan(plan, campaign=campaign, engine="fake", timeout=3)
            with mock.patch.object(lab, "EngineProber", FakeProber):
                with self.assertRaises(ValueError):
                    lab.run_lab_plan(plan, campaign=campaign, engine="fake", timeout=3,
                                     deadline=time.time() - 1)

    def test_canonicalize_evidence_uses_manifest_sha(self):
        results = {"findings": [{"finding_id": "a"}, {"finding_id": "b"}]}
        eid = lab.canonicalize_evidence(results, "a" * 64)
        self.assertEqual(eid, "ev-aaaaaaaaaaaaaaaa")
        self.assertEqual([f["evidence_ids"] for f in results["findings"]],
                         [[eid], [eid]])


class TestEngineProberRedirectFlag(unittest.TestCase):
    def test_prober_passes_no_redirect_when_requested(self):
        class Done:
            returncode = 0
            stdout = "replay -u <url>"
            stderr = ""

        with tempfile.TemporaryDirectory() as td:
            engine = os.path.join(td, "sweep")
            with open(engine, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n")
            os.chmod(engine, 0o755)
            seen = {}

            def fake_run(argv, **kwargs):
                if "-u" in argv:
                    seen["argv"] = list(argv)
                    out = argv[argv.index("-o") + 1]
                    os.makedirs(out, exist_ok=True)
                    with open(os.path.join(out, "replay.json"), "w", encoding="utf-8") as fh:
                        json.dump({"status": 200, "headers": {}, "body": "ok",
                                   "final_url": argv[argv.index("-u") + 1],
                                   "error": "", "ms": 1}, fh)
                return Done()

            with mock.patch("vc.probe.subprocess.run", side_effect=fake_run):
                from vc.probe import EngineProber
                prober = EngineProber(engine, timeout=2, follow_redirects=False)
                try:
                    result = prober({"url": "http://127.0.0.1:18099/"})
                finally:
                    prober.close()
            self.assertEqual(result["status"], 200)
            self.assertIn("--no-redirect", seen["argv"])


if __name__ == "__main__":
    unittest.main()
