"""ASCII live progress 的纯单元测试（不依赖真实 TTY）。"""
from __future__ import annotations

import io
import time
import unittest

from vc import ascii_progress as ap


class TTYBuffer(io.StringIO):
    def isatty(self):
        return True


class TestAsciiProgress(unittest.TestCase):
    def test_ascii_live_panel_tracks_real_events(self):
        buf = TTYBuffer()
        prog = ap.AsciiProgress(stream=buf, mode="ascii")
        try:
            prog({"event": "campaign_start", "profile": "redteam-lab", "targets": 1,
                  "campaign_id": "camp-test"})
            prog({"event": "stage_start", "stage": "intake"})
            prog({"event": "stage_end", "stage": "intake", "status": "completed"})
            prog({"event": "stage_start", "stage": "lab-post"})
            prog({"event": "redteam_start", "plan_id": "lab-upload"})
            prog({"event": "redteam_phase_start", "phase": "initial_access",
                  "detail": "http-file-upload"})
            time.sleep(0.12)
            prog({"event": "redteam_phase_end", "phase": "initial_access",
                  "status": "verified"})
            prog({"event": "redteam_phase_start", "phase": "privilege_escalation",
                  "detail": "suid-find"})
            time.sleep(0.12)
        finally:
            prog.close()
        out = buf.getvalue()
        self.assertIn("KARA LIVE", out)
        self.assertIn("redteam-lab", out)
        self.assertIn("lab-post", out)
        self.assertIn("初始访问", out)
        self.assertIn("权限提升", out)
        self.assertIn("\x1b[", out)
        self.assertIn("\x1b[2K", out)
        self.assertGreater(out.count("KARA LIVE"), 1)

    def test_plain_mode_prints_synced_events(self):
        buf = io.StringIO()
        prog = ap.AsciiProgress(stream=buf, mode="plain")
        try:
            prog({"event": "campaign_start", "profile": "local-lab", "targets": 2})
            prog({"event": "stage_start", "stage": "recon"})
            prog({"event": "stage_end", "stage": "recon", "status": "completed"})
            prog({"event": "lab_step_start", "kind": "ssrf", "name": "回连"})
            prog({"event": "lab_step_end", "kind": "ssrf", "status": "verified"})
        finally:
            prog.close()
        out = buf.getvalue()
        self.assertIn("[kara] >> stage recon", out)
        self.assertIn("[kara] -- stage recon=completed", out)
        self.assertIn(">> step ssrf", out)
        self.assertIn("-- step ssrf=verified", out)

    def test_auto_non_tty_is_noop(self):
        buf = io.StringIO()
        prog = ap.make_progress(stream=buf, mode="auto")
        prog({"event": "campaign_start", "profile": "default", "targets": 1})
        prog.close()
        self.assertEqual(buf.getvalue(), "")

    def test_each_phase_has_distinct_ascii_frames(self):
        samples = {}
        for phase in ("recon", "validate", "initial_access",
                      "privilege_escalation", "lateral_movement",
                      "persistence", "collection", "rollback"):
            a = ap._anim_lines(phase, 1, "detail", True)
            b = ap._anim_lines(phase, 7, "detail", True)
            self.assertEqual(len(a), 2)
            self.assertNotEqual(a, b)
            samples[phase] = a
        self.assertEqual(len({tuple(v) for v in samples.values()}), len(samples))
        for phase in samples:
            for line in samples[phase]:
                self.assertTrue(all(ord(ch) < 128 for ch in line),
                                f"non-ASCII animate char in {phase}: {line!r}")


if __name__ == "__main__":
    unittest.main()
