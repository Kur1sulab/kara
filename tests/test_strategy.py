"""策略层 kara.strategy/v1 单元测试。"""
from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest

from vc import strategy as st


def _finding(**kw):
    base = {
        "finding_id": "f-1", "title": "未授权接口", "sev": "high",
        "state": "uncertain", "target": "https://yx.example.com",
        "endpoint": "https://yx.example.com/api/user?id=2",
        "evidence": "HTTP 200 返回了其它用户字段", "reason": "unauth_data",
        "sources": "kara-sweep", "cve": "",
    }
    base.update(kw)
    return base


class TestStrategy(unittest.TestCase):
    def test_refuted_finding_produces_no_actions(self):
        doc = st.build_strategy(findings_doc={"findings": [
            _finding(state="refuted")]})
        self.assertEqual(doc["actions"], [])
        self.assertEqual(doc["summary"]["decision"], "complete")
        self.assertIn("no_actions", doc["summary"]["stop_reasons"])

    def test_auth_required_action_is_blocked_without_cookie_coverage(self):
        f = _finding()
        doc = st.build_strategy(findings_doc={"findings": [f]})
        self.assertEqual(doc["summary"]["decision"], "blocked")
        self.assertIn("all_actions_blocked", doc["summary"]["stop_reasons"])
        act = doc["actions"][0]
        self.assertEqual(act["kind"], "confirm_authz_diff")
        self.assertEqual(act["state"], "blocked")
        self.assertEqual(act["blocked_reason"], "missing_auth_context")

        auth = {"status": "partial",
                "covered_targets": ["https://yx.example.com"],
                "missing_targets": ["https://hr.example.com"],
                "expires_at": None}
        doc2 = st.build_strategy(findings_doc={"findings": [f]},
                                 auth_context=auth)
        self.assertEqual(doc2["summary"]["decision"], "continue")
        act2 = doc2["actions"][0]
        self.assertEqual(act2["state"], "proposed")
        self.assertNotIn("blocked_reason", act2)

    def test_verified_upload_deepens_chain_and_includes_path_ref(self):
        f = _finding(finding_id="f-up", title="文件上传 webshell", sev="critical",
                     state="verified", target="http://lab/app",
                     evidence="上传后解析执行", reason="upload_exec_verified")
        paths = {"confirmed_paths": [{"path_id": "p-1", "finding_id": "f-up",
                                      "edges": [{"finding_id": "f-up"}]}]}
        doc = st.build_strategy(findings_doc={"findings": [f]}, paths_doc=paths)
        kinds = [a["kind"] for a in doc["actions"]]
        self.assertIn("post_access_enum", kinds)
        self.assertIn("rollback_upload_artifact", kinds)
        for act in doc["actions"]:
            self.assertEqual(act["attack_path_id"], "p-1")
            self.assertEqual(act["state"], "proposed")
        self.assertGreaterEqual(doc["actions"][0]["score"],
                                doc["actions"][-1]["score"])

    def test_budget_exhausted_stops_decision(self):
        doc = st.build_strategy(findings_doc={"findings": [_finding()]},
                                budget_exhausted=True)
        self.assertEqual(doc["summary"]["decision"], "blocked")
        self.assertIn("budget_exhausted", doc["summary"]["stop_reasons"])

    def test_output_is_deterministic_except_generated_at(self):
        f = _finding()
        a = st.build_strategy(findings_doc={"findings": [f]})
        b = st.build_strategy(findings_doc={"findings": [f]})
        a.pop("generated_at")
        b.pop("generated_at")
        self.assertEqual(a, b)
        self.assertEqual(a["actions"][0]["action_id"],
                         st.build_strategy(findings_doc={"findings": [f]})["actions"][0]["action_id"])

    def test_classify_finding_covers_main_classes(self):
        cases = [
            ("文件上传 webshell", "upload"),
            ("SQL 注入", "sqli"),
            ("SSRF 回连", "ssrf"),
            ("Java 反序列化", "deserialization"),
            ("CVE-2026-0001 验证", "cve"),
            ("未授权访问", "access_control"),
            ("弱口令登录", "auth"),
            ("敏感信息泄露", "exposure"),
            ("权限提升：SUID find 获得 root C2 会话", "privilege_escalation"),
            ("初始访问：HTTP 命令注入拿到 C2 会话", "initial_access"),
        ]
        for title, expected in cases:
            f = {"title": title, "redteam_lab": title.startswith(("权限提升", "初始访问"))}
            self.assertEqual(st.classify_finding(f), expected, title)

    def test_build_from_campaign_dir_reads_auth_context_paths_and_budget(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "state.json"), "w", encoding="utf-8") as fh:
                json.dump({"campaign_id": "camp-1", "profile": "default",
                           "data_nature": "real_target",
                           "targets": ["https://yx.example.com"], "stop_reason": ""}, fh)
            with open(os.path.join(d, "findings.json"), "w", encoding="utf-8") as fh:
                json.dump({"findings": [_finding()]}, fh)
            with open(os.path.join(d, "attack-paths.json"), "w", encoding="utf-8") as fh:
                json.dump({"confirmed_paths": [{"path_id": "p-9", "finding_id": "f-1",
                                                "edges": [{"finding_id": "f-1"}]}]}, fh)
            with open(os.path.join(d, "events.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"id": "e1", "kind": "auth_context", "payload": {
                    "status": "full", "targets_total": 1,
                    "covered_targets": ["https://yx.example.com"],
                    "missing_targets": [], "expires_at": None}}) + "\n")
            doc = st.build_from_campaign_dir(d)
            self.assertEqual(doc["campaign_id"], "camp-1")
            self.assertEqual(doc["auth_context"]["status"], "full")
            self.assertEqual(doc["summary"]["decision"], "continue")
            self.assertEqual(doc["actions"][0].get("attack_path_id"), "p-9")
            with open(os.path.join(d, "events.jsonl"), "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"id": "e2", "kind": "budget_exhausted",
                                     "payload": {"phase": "validate"}}) + "\n")
            doc2 = st.build_from_campaign_dir(d)
            self.assertIn("budget_exhausted", doc2["summary"]["stop_reasons"])


if __name__ == "__main__":
    unittest.main()
