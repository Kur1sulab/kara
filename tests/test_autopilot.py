"""策略自动规划（lab profile → sealed plan）与 autopilot dry-run 测试。"""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from vc import autopilot as ap
from vc import redteam as rt
from vc import strategy_plan as sp

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "redteam_lab")


def _finding(fid, title, category="", state="verified"):
    return {
        "finding_id": fid, "title": title, "sev": "high", "state": state,
        "target": "http://127.0.0.1:18088/ping", "endpoint": "http://127.0.0.1:18088/ping",
        "evidence": "e", "reason": category, "sources": "redteam-lab",
        "redteam_lab": True,
    }


def _partial_campaign(d):
    state = {"campaign_id": "camp-partial", "profile": "redteam-lab",
             "data_nature": "synthetic_lab", "targets": ["http://127.0.0.1:18088"],
             "stop_reason": ""}
    findings = {"findings": [
        _finding("f-ia", "初始访问：HTTP 命令注入拿到 C2 会话", "initial_access"),
        _finding("f-col", "后渗透采集：目标会话权限与证据已回传", "collection"),
    ]}
    with open(os.path.join(d, "state.json"), "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    with open(os.path.join(d, "findings.json"), "w", encoding="utf-8") as fh:
        json.dump(findings, fh)
    with open(os.path.join(d, "events.jsonl"), "w", encoding="utf-8") as fh:
        fh.write("")


class TestAutopilot(unittest.TestCase):
    def test_lab_profile_loads_and_builds_sealed_plan(self):
        profile = sp.load_lab_profile(os.path.join(FIX, "lab-profile.json"))
        strategy = {
            "schema": "kara.strategy/v1", "campaign_id": "c1",
            "targets": ["http://127.0.0.1:18088"],
            "summary": {"decision": "continue"},
            "actions": [
                {"action_id": "a1", "kind": "privilege_escalation_probe", "state": "proposed",
                 "target": "http://127.0.0.1:18088/ping"},
                {"action_id": "a2", "kind": "lateral_discovery", "state": "proposed",
                 "target": "http://127.0.0.1:18088/ping"},
            ],
        }
        plan = sp.build_plan_from_strategy(strategy, profile)
        self.assertEqual(plan["schema"], "kara.redteam-plan/v1")
        self.assertEqual(plan["privilege_escalation"]["kind"], "sudo-find")
        self.assertEqual(plan["lateral_movement"]["kind"], "http-master-token")
        self.assertEqual(plan["persistence"], {"kind": "none"})
        # collection 仅保留已产出会话 app-root / internal 的项
        self.assertEqual({c["session"] for c in plan["collection"]}, {"app-root", "internal"})
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "plan.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(plan, fh)
            loaded = rt.load_plan(p)
            self.assertEqual(loaded["doc"]["plan_sha256"], plan["plan_sha256"])

    def test_persistence_requirement_pulls_lateral_and_privilege_prerequisites(self):
        profile = sp.load_lab_profile(os.path.join(FIX, "lab-profile.json"))
        strategy = {
            "schema": "kara.strategy/v1", "campaign_id": "c2",
            "targets": ["http://127.0.0.1:18088"],
            "summary": {"decision": "continue"},
            "actions": [{"action_id": "a1", "kind": "verify_persistence_and_rollback",
                         "state": "proposed", "target": "http://127.0.0.1:18088/ping"}],
        }
        plan = sp.build_plan_from_strategy(strategy, profile)
        self.assertEqual(plan["privilege_escalation"]["kind"], "sudo-find")
        self.assertEqual(plan["lateral_movement"]["kind"], "http-master-token")
        self.assertEqual(plan["persistence"]["kind"], "cron-beacon")
        self.assertEqual({c["session"] for c in plan["collection"]},
                         {"app-root", "internal"})

    def test_missing_capability_fails_closed(self):
        profile = sp.load_lab_profile(os.path.join(FIX, "lab-profile.json"))
        profile["capabilities"].pop("lateral_movement")
        strategy = {
            "schema": "kara.strategy/v1", "campaign_id": "c3",
            "targets": ["http://127.0.0.1:18088"],
            "summary": {"decision": "continue"},
            "actions": [{"action_id": "a1", "kind": "lateral_discovery",
                         "state": "proposed", "target": "http://127.0.0.1:18088/ping"}],
        }
        with self.assertRaises(sp.StrategyPlanError):
            sp.build_plan_from_strategy(strategy, profile)

    def test_plan_only_and_dry_run_state(self):
        profile_path = os.path.join(FIX, "lab-profile.json")
        profile = sp.load_lab_profile(profile_path)
        with tempfile.TemporaryDirectory() as d:
            _partial_campaign(d)
            rec = ap.plan_only(d, profile, 1)
            self.assertEqual(rec["status"], "planned")
            self.assertEqual(sorted(rec["required_phases"]),
                             ["lateral_movement", "privilege_escalation"])
            self.assertTrue(os.path.isfile(rec["plan_path"]))
            self.assertEqual(rt.load_plan(rec["plan_path"])["doc"]["plan_id"],
                             rec["plan_id"])
            state = ap.run_autopilot(None, campaign_dir=d, profile_path=profile_path,
                                     max_rounds=1, execute=False)
            self.assertEqual(state["status"], "planned")
            self.assertEqual(state["stop_reason"], "dry_run")
            self.assertEqual(len(state["rounds"]), 1)
            self.assertTrue(os.path.isfile(os.path.join(d, "autopilot-state.json")))

    def test_plan_only_blocked_when_profile_lacks_phase(self):
        profile = sp.load_lab_profile(os.path.join(FIX, "lab-profile.json"))
        profile["capabilities"].pop("privilege_escalation")
        with tempfile.TemporaryDirectory() as d:
            _partial_campaign(d)
            rec = ap.plan_only(d, profile, 1)
            self.assertEqual(rec["status"], "blocked")
            self.assertIn("privilege_escalation", rec.get("error", ""))


if __name__ == "__main__":
    unittest.main()
