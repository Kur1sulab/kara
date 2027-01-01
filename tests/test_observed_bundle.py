"""observed_bundle 只读 ZIP/SQLite 契约测试。"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
import zipfile

from vc.observed_bundle import load_bundle


class TestObservedBundle(unittest.TestCase):
    def _make_zip(self, root: str) -> str:
        db_path = os.path.join(root, "kara-vuln.db")
        con = sqlite3.connect(db_path)
        con.executescript("""
        create table findings(
          id integer primary key, key text, asset text, endpoint text, title text,
          sev text, sources text, evidence text, repro text, status text,
          files text, verify_state text, pipe_state text
        );
        """)
        con.execute("insert into findings values(1,?,?,?,?,?,?,?,?,?,?,?,?)", (
            "k1", "lab.example", "http://lab.example", "缺少安全头", "low",
            "sweep-secheaders", "L1 only", "curl", "待验证", "C:/out/lab.example/secheaders.json", "", ""))
        con.commit(); con.close()
        out = os.path.join(root, "out", "lab.example", "strike")
        os.makedirs(out)
        findings = {
            "target": "lab.example",
            "findings": [{"id": "LS-001", "name": "缺少安全头", "severity": "low",
                          "level": "L1", "target": "http://lab.example:80/",
                          "raw_ref": "evidence/LS-001.txt"}],
        }
        with open(os.path.join(out, "findings.json"), "w", encoding="utf-8") as fh:
            json.dump(findings, fh)
        evidence = os.path.join(out, "evidence")
        os.makedirs(evidence)
        with open(os.path.join(evidence, "LS-001.txt"), "w", encoding="utf-8") as fh:
            fh.write("GET / => 200\n")
        zip_path = os.path.join(root, "bundle.zip")
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.write(db_path, "bundle/kara/kara-vuln.db")
            zf.write(os.path.join(out, "findings.json"), "bundle/kara/out/lab.example/strike/findings.json")
            zf.write(os.path.join(evidence, "LS-001.txt"),
                     "bundle/kara/out/lab.example/strike/evidence/LS-001.txt")
        return zip_path

    def test_sqlite_is_source_of_truth_and_l1_stays_uncertain(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = load_bundle(self._make_zip(td))
            self.assertEqual(bundle["schema"], "kara.observed-bundle/v1")
            self.assertEqual(bundle["stats"]["findings"], 1)
            self.assertEqual(bundle["findings"][0]["state"], "uncertain")
            self.assertEqual(bundle["runs"][0]["findings_count"], 1)
            self.assertEqual(bundle["runs"][0]["state"], "uncertain")

    def test_bad_zip_is_rejected_without_extraction(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "bad.zip")
            with open(p, "wb") as fh:
                fh.write(b"not a zip")
            with self.assertRaises(ValueError):
                load_bundle(p)

    def test_parent_traversal_member_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "bad.zip")
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("../escape.txt", "x")
            with self.assertRaises(ValueError):
                load_bundle(p)


if __name__ == "__main__":
    unittest.main()
