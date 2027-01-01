"""策略→计划草案→对齐/封印门 单元测试。"""
from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest

from vc import redteam as rt
from vc import strategy_plan as sp


def _strategy(actions, targets=("http://127.0.0.1:18091",)):
    return {
        "schema": "kara.strategy/v1",
        "playbook_version": "test",
        "campaign_id": "camp-test",
        "targets": list(targets),
        "summary": {"decision": "continue"},
        "actions": actions,
    }


def _action(kind, aid="a1", target="http://127.0.0.1:18091/vuln"):
    return {"action_id": aid, "kind": kind, "title": kind, "state": "proposed",
            "target": target, "finding_ids": ["f1"], "why": "evidence",
            "expected_evidence": "proof", "score": 70.0}


class TestStrategyPlan(unittest.TestCase):
    def test_build_draft_maps_phases_and_marks_non_executable(self):
        s = _strategy([
            _action("privilege_escalation_probe", "a1"),
            _action("lateral_discovery", "a2"),
            _action("evidence_consolidation", "a3"),
        ])
        draft = sp.build_draft(s)
        self.assertEqual(draft["schema"], sp.SCHEMA_DRAFT)
        self.assertIs(draft["executable"], False)
        self.assertEqual(draft["profile"], "redteam-lab")
        self.assertEqual(draft["targets"], ["http://127.0.0.1:18091"])
        self.assertTrue(draft["plan_id"].startswith("lab-draft-"))
        phases = [x["phase"] for x in draft["steps"]]
        self.assertEqual(phases, ["privilege_escalation", "lateral_movement"])
        for step in draft["steps"]:
            self.assertEqual(step["status"], "needs_operator_input")
            self.assertTrue(step["required_inputs"])
            self.assertTrue(step["candidate_kinds"])
        self.assertEqual(draft["unmapped_actions"], 1)
        self.assertEqual(draft["approval"]["state"], "draft")

    def test_rejects_public_target_or_no_mapped_actions(self):
        with self.assertRaises(sp.StrategyPlanError):
            sp.build_draft(_strategy([_action("privilege_escalation_probe",
                                              target="https://www.example.com/vuln")],
                                     targets=("https://www.example.com",)))
        with self.assertRaises(sp.StrategyPlanError):
            sp.build_draft(_strategy([_action("evidence_consolidation")]))
        with self.assertRaises(sp.StrategyPlanError):
            sp.build_draft(_strategy([_action("privilege_escalation_probe")]),
                           plan_id="bad-id")

    def test_load_draft_rejects_tampered_state_and_links(self):
        draft = sp.build_draft(_strategy([_action("privilege_escalation_probe")]))
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "draft.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(draft, fh)
            self.assertEqual(sp.load_draft(p)["plan_id"], draft["plan_id"])
            draft2 = copy.deepcopy(draft)
            draft2["executable"] = True
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(draft2, fh)
            with self.assertRaises(sp.StrategyPlanError):
                sp.load_draft(p)
            link = os.path.join(d, "link.json")
            os.symlink(p, link)
            with self.assertRaises(sp.StrategyPlanError):
                sp.load_draft(link)

    def test_alignment_reports_missing_and_extra_phases(self):
        s = _strategy([
            _action("privilege_escalation_probe", "a1"),
            _action("lateral_discovery", "a2"),
            _action("evidence_consolidation", "a3"),
        ])
        plan_path = os.path.join(os.path.dirname(__file__), "fixtures",
                                 "dvwa_lab", "plan-upload.json")
        plan = rt.load_plan(plan_path)["doc"]
        align = sp.align_plan_with_strategy(s, plan)
        self.assertEqual(align["required_phases"],
                         ["privilege_escalation", "lateral_movement"])
        self.assertEqual(align["covered_required_phases"], [])
        self.assertEqual(align["missing_phases"],
                         ["privilege_escalation", "lateral_movement"])
        self.assertEqual(align["extra_plan_phases"],
                         ["initial_access", "collection"])
        self.assertFalse(align["aligned"])
        self.assertEqual(align["coverage_ratio"], 0.0)

    def test_alignment_full_chain_plan_is_aligned(self):
        s = _strategy([_action("verify_persistence_and_rollback", "a1",
                               target="http://127.0.0.1:18088/ping")],
                      targets=("http://127.0.0.1:18088",))
        plan_path = os.path.join(os.path.dirname(__file__), "fixtures",
                                 "redteam_lab", "plan-suid-find.json")
        plan = rt.load_plan(plan_path)["doc"]
        align = sp.align_plan_with_strategy(s, plan)
        self.assertEqual(align["required_phases"], ["persistence"])
        self.assertEqual(align["covered_required_phases"], ["persistence"])
        self.assertEqual(align["missing_phases"], [])
        self.assertTrue(align["aligned"])
        self.assertEqual(align["coverage_ratio"], 1.0)

    def test_seal_plan_checked_roundtrip_and_reject_bad_target(self):
        plan_path = os.path.join(os.path.dirname(__file__), "fixtures",
                                 "dvwa_lab", "plan-upload.json")
        doc = json.load(open(plan_path, encoding="utf-8"))
        sealed = rt.seal_plan_checked(doc)
        self.assertEqual(sealed["plan_sha256"], doc["plan_sha256"])
        bad = copy.deepcopy(doc)
        bad["initial_access"]["url"] = "https://8.8.8.8/upload"
        with self.assertRaises(rt.RedteamError):
            rt.seal_plan_checked(bad)


if __name__ == "__main__":
    unittest.main()
