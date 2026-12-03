#!/usr/bin/env python3
"""整条链的活体验证：回连 → 凭据 → 越权 → 业务逻辑 → CVE。

全部请求真的发出去（经引擎 replay），靶子是 tests/fixtures/mock_chain_target.py。
断言按**判定词**卡，不按「跑完没报错」卡——判不了也得算失败。
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(HERE, "fixtures"))

from vc import oob as oob_mod          # noqa: E402
from vc import chain as chain_mod      # noqa: E402
from vc import cveverify as cv_mod     # noqa: E402
from vc import probe as probe_mod      # noqa: E402
from mock_chain_target import MockChain  # noqa: E402

ENGINE = os.path.join(ROOT, "engine", "sweep")


def _engine_ok() -> bool:
    return os.path.isfile(ENGINE) and os.access(ENGINE, os.X_OK)


@unittest.skipUnless(_engine_ok(), "引擎不在（%s），活体链路需要真引擎" % ENGINE)
class ChainLiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="kara-oob-test-")
        hits = os.path.join(cls.tmp, "hits.jsonl")
        cls.oob = oob_mod.OobServer(http_host="127.0.0.1", http_port=0,
                                    dns_host="127.0.0.1", dns_port=0,
                                    hits_path=hits)
        cls.ports = cls.oob.start()
        cls.mock = MockChain(port=0, dns_port=cls.ports["dns_port"])
        cls.mock.start()
        cls.pr = probe_mod.EngineProber(ENGINE, timeout=8)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.pr.close()
        finally:
            cls.mock.stop()
            cls.oob.stop()

    # ── 1. 本地回连 ──
    def test_01_oob_http(self):
        """靶子被诱导请求 OOB → OOB 必须记到这条 HTTP 回连，且带我们的令牌。"""
        cb = self.oob.url("127.0.0.1", "/cb/" + self.oob.token)
        r = self.pr({"url": self.mock.url("/ssrf?u=" + cb)})
        self.assertEqual(r["status"], 200, r.get("error"))
        hits = [h for h in self.oob.hits(token_only=True) if h["kind"] == "http"]
        self.assertTrue(hits, "OOB 没记到 HTTP 回连")
        self.assertIn(self.oob.token, hits[-1]["path"])

    def test_02_oob_dns(self):
        """靶子解析带令牌的域名 → OOB 必须记到 QNAME。"""
        name = "dns-%s.oob.test" % self.oob.token
        r = self.pr({"url": self.mock.url("/dns?h=" + name)})
        self.assertEqual(r["status"], 200, r.get("error"))
        hits = [h for h in self.oob.hits(token_only=True) if h["kind"] == "dns"]
        self.assertTrue(hits, "OOB 没记到 DNS 查询")
        self.assertIn("oob.test", hits[-1]["qname"])

    # ── 2. 凭据 ──
    def test_03_login_ok(self):
        v = chain_mod.login(self.pr, self.mock.url("/login"), "alice", "Alice@2026")
        self.assertEqual(v["verdict"], "success", v.get("reason"))
        self.assertIn("Cookie", (v.get("session") or {}).get("headers", {}))

    def test_04_login_bad(self):
        v = chain_mod.login(self.pr, self.mock.url("/login"), "alice", "wrong-pass")
        self.assertEqual(v["verdict"], "denied", v.get("reason"))

    # ── 3. 越权（拿凭据之后）──
    def test_05_idor_exposed(self):
        v = chain_mod.login(self.pr, self.mock.url("/login"), "alice", "Alice@2026")
        self.assertEqual(v["verdict"], "success")
        res = chain_mod.idor(self.pr, self.mock.url("/api/order?id={v}"), "id", "1",
                             ["2", "3"], session=v["session"])
        self.assertEqual(res["verdict"], "exposed", res.get("reason"))
        self.assertTrue(all(c.get("level") == "L2" for c in res["confirmed"]))

    def test_06_idor_safe_target(self):
        v = chain_mod.login(self.pr, self.mock.url("/login"), "alice", "Alice@2026")
        res = chain_mod.idor(self.pr, self.mock.url("/api/order_safe?id={v}"), "id", "1",
                             ["2", "3"], session=v["session"])
        self.assertEqual(res["verdict"], "not_vulnerable", res.get("reason"))

    # ── 4. 业务逻辑 ──
    def test_07_logic_negative(self):
        res = chain_mod.logic(self.pr, self.mock.url("/api/price"), "POST",
                              "amount={v}", "amount", normal_value="1")
        self.assertEqual(res["verdict"], "accepted", res.get("reason"))
        cases = {c["case"]: c for c in res["accepted"]}
        self.assertIn("负数", cases, res)

    # ── 5. CVE：L1 → L2 ──
    def test_08_cve_confirmed(self):
        out = cv_mod.run(self.pr, self.mock.url("/"), product="apache_httpd", version="2.4.49")
        self.assertGreaterEqual(out["matched"], 1, "没匹配到规则")
        confirmed = [r for r in out["results"] if r["verdict"] == "confirmed"]
        self.assertTrue(confirmed, out["summary"])
        self.assertEqual(confirmed[0]["level"], "L2")
        self.assertEqual(confirmed[0]["id"], "CVE-2021-41773")

    def test_09_cve_version_out_of_range(self):
        """版本不在受影响区间时必须一条都不挑——别把 2.4.50 判成漏洞。"""
        out = cv_mod.run(self.pr, self.mock.url("/"), product="apache_httpd", version="2.4.58")
        self.assertEqual(out["matched"], 0, out["summary"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
