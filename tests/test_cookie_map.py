"""--cookie-map 单元测试：匹配、校验与敏感值不落日志。"""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from vc import scans as sc


class TestCookieMap(unittest.TestCase):
    def test_load_and_select_priority(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cookies.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({
                    "yx": "SESSION=yx",
                    "deep.example.com": "SESSION=deep",
                    "Example.ORG.": "SESSION=org",
                }, fh)
            cm = sc.load_cookie_map(path)
            self.assertEqual(sc.select_cookie("https://yx.qianhaipower.com/x", cm),
                             "SESSION=yx")
            self.assertEqual(sc.select_cookie("http://a.deep.example.com:8080/", cm),
                             "SESSION=deep")
            self.assertEqual(sc.select_cookie("https://example.org/", cm),
                             "SESSION=org")
            self.assertEqual(sc.select_cookie("https://sub.example.org/", cm),
                             "SESSION=org")
            self.assertEqual(sc.select_cookie("https://other.example.net/", cm), "")

    def test_reject_malformed_cookie_maps(self):
        bad_payloads = [
            ["not", "dict"],
            {"": "SESSION=x"},
            {"yx": ""},
            {"yx": "SESSION=x\r\nX-Injected: 1"},
            {"yx": "x" * (sc.COOKIE_MAX_BYTES + 1)},
        ]
        for payload in bad_payloads:
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "c.json")
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh)
                with self.assertRaises(sc.ScanError):
                    sc.load_cookie_map(p)

    def test_cookie_coverage_summary_has_no_secret_values(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cookies.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"yx": "SESSION=secret-value"}, fh)
            cov = sc.cookie_coverage(
                ["https://yx.qianhaipower.com", "https://hr.qianhaipower.com"], path)
            self.assertEqual(cov["status"], "partial")
            self.assertEqual(cov["covered_targets"], ["https://yx.qianhaipower.com"])
            self.assertEqual(cov["missing_targets"], ["https://hr.qianhaipower.com"])
            self.assertIsNone(cov["expires_at"])
            self.assertNotIn("secret-value", json.dumps(cov, ensure_ascii=False))

    def test_empty_path_returns_empty_map(self):
        self.assertEqual(sc.load_cookie_map(""), {})

    def test_manager_normalizes_keys(self):
        mgr = sc.ScanManager(":memory:", tempfile.gettempdir(), engine="",
                             cookie_map={"YX.": "SESSION=1"})
        self.assertEqual(mgr.cookie_map, {"yx": "SESSION=1"})

    def test_scan_manager_injects_cookie_via_env_not_logs(self):
        with tempfile.TemporaryDirectory() as d:
            eng = os.path.join(d, "fake-sweep")
            outfile = os.path.join(d, "cookie.txt")
            with open(eng, "w", encoding="utf-8") as fh:
                fh.write("#!/usr/bin/env python3\n"
                         "import os\n"
                         "open(os.environ['COOKIE_OUT'], 'w').write("
                         "os.environ.get('KARA_COOKIE', ''))\n"
                         "print('fingerprint done')\n")
            os.chmod(eng, 0o755)
            os.environ["COOKIE_OUT"] = outfile
            try:
                db = os.path.join(d, "vuln.db")
                mgr = sc.ScanManager(db, os.path.join(d, "inbox"), engine=eng,
                                     timeout=30, cookie_map={"example.com": "SESSION=secret"})
                res = mgr.start("fingerprint", ["http://app.example.com/"], parallel=1, timeout=30)
                import time
                for _ in range(100):
                    job = mgr.job(res["job_id"])
                    if job.get("status") not in ("queued", "running"):
                        break
                    time.sleep(0.05)
                with open(outfile, encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), "SESSION=secret")
                logs = "\n".join(mgr.job(res["job_id"])["log"]["lines"])
                self.assertIn("[auth] 已匹配目标登录态 Cookie", logs)
                self.assertNotIn("SESSION=secret", logs)
            finally:
                os.environ.pop("COOKIE_OUT", None)


if __name__ == "__main__":
    unittest.main()
