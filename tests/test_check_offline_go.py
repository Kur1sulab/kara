"""Run the real offline gate against Go source fixtures; never execute the fixtures."""

import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest


GATE = pathlib.Path(__file__).resolve().parents[1] / "tools" / "check_offline.py"
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "check_offline"


class TestCheckOfflineGo(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / "tools").mkdir()
        self.gate = self.root / "tools" / GATE.name
        shutil.copyfile(GATE, self.gate)

    def write_source(self, name, source):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(source).lstrip("\n"), encoding="utf-8")

    def run_gate(self):
        return subprocess.run(
            [sys.executable, str(self.gate)], cwd=self.root,
            capture_output=True, text=True, encoding="utf-8", timeout=10,
        )

    def test_passes_clean_file_with_comments_and_strings(self):
        self.write_source("engine-go/clean.go", r'''
            package fixture
            import "net/http"
            var _ = http.Server{}
            // _, _ = http.Post("https://outside.test/", "text/plain", nil)
            /*
            _, _ = http.Get("https://outside.test/")
            */
            const _ = `http.Get("https://outside.test/")`
            const _ = "http.Get(\"https://outside.test/\")" // http.DefaultClient
        ''')
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 个 Go 文件", result.stdout)

    def test_skips_nested_go_test_doubles_but_checks_production_files(self):
        source = (FIXTURES / "outbound.go").read_text(encoding="utf-8")
        self.write_source("engine-go/probe/outbound_test.go", source)
        self.write_source("engine-go/probe/outbound.go", source)
        result = self.run_gate()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("  engine-go/probe/outbound.go:7  net.Dial", result.stdout)
        self.assertIn("192.0.2.10", result.stdout)
        self.assertNotIn("outbound_test.go", result.stdout)
        self.assertIn("1 个 Go 文件；Python 违规 0 条 / Go 违规 1 条", result.stdout)

    def test_reports_shell_downloaders_without_flags(self):
        self.write_source("scripts/download.sh", (FIXTURES / "download.sh").read_text(encoding="utf-8"))
        result = self.run_gate()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("  scripts/download.sh:2  调用 curl\n", result.stdout)
        self.assertIn("  scripts/download.sh:3  调用 wget\n", result.stdout)
        self.assertIn("脚本违规 2 条", result.stdout)

    def test_passes_targets_supplied_at_runtime_and_inert_client_values(self):
        self.write_source("engine-go/target.go", '''
            package fixture
            import (
                "context"
                "net"
                "net/http"
            )
            func probe(ctx context.Context, host, port, target string, req *http.Request) {
                _, _ = net.Dial("tcp", target)
                _, _ = net.DialTimeout("tcp", net.JoinHostPort(host, port), 0)
                dialer := net.Dialer{}
                _, _ = dialer.DialContext(ctx, "localhost" + target)
                _, _ = http.Get("https://" + target + "/status")
                _, _ = http.Head(target)
                _, _ = http.Post(target, "text/plain", nil)
                _, _ = http.PostForm(target, nil)
                _, _ = http.NewRequest(http.MethodGet, target, nil)
                _, _ = http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
                _, _ = http.DefaultClient.Do(req)
                _, _ = (&http.Client{}).Do(req)
                client := &http.Client{}
                _, _ = client.Get(target)
                _, _ = client.Do(req)
                _ = http.DefaultClient
                _ = net.Dialer{}
                _ = dialer.Dial
            }
        ''')
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 个 Go 文件；Python 违规 0 条 / Go 违规 0 条", result.stdout)

    def test_passes_loopback_dial_and_http_calls(self):
        self.write_source("engine-go/local.go", '''
            package fixture
            import (
                "net"
                "net/http"
            )
            var _, _ = net.Dial("tcp", "127.0.0.1:1234")
            var _, _ = net.DialTimeout("tcp", /* address */ `localhost:1234`, 0)
            var _, _ = (&net.Dialer{}).Dial("tcp", "[::1]:1234")
            var _, _ = http.NewRequest(http.MethodGet, "http://localhost:1234/path", nil)
            var _, _ = http.DefaultClient.Get("http://[::1]:1234/path")
            var _, _ = (&http.Client{}).Get("https://127.0.0.1/path")
            var _, _ = net.Dial("tcp", net.JoinHostPort("::1", "8080"))
            var _, _ = net.Dial("unix", "/var/run/kara.sock")
            var _, _ = http.Get("HTTP://LOCALHOST.?debug=1")
            var _, _ = http.Get("http://127.0.0.2/path")
            var _, _ = http.NewRequest(http.MethodGet, "/health", nil)
        ''')
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Go 违规 0 条", result.stdout)

    def test_skips_vendor_git_and_go_files_outside_engine(self):
        for path in ("engine-go/sub/vendor/ignored.go", "engine-go/.git/ignored.go", "other/ignored.go"):
            self.write_source(path, '''
                package fixture
                import "net"
                var _, _ = net.Dial("tcp", "192.0.2.10:443")
            ''')
        self.write_source("engine-go/clean.go", "package fixture\n")
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 个 Go 文件", result.stdout)

    def test_reports_only_hard_coded_targets_with_aliased_imports(self):
        self.write_source("engine-go/network.go", r'''
            package fixture
            import (
                n "net"
                h "net/http"
            )
            func probe(target, path, port string) {
                _, _ = h.Get("http://localhost.outside.test/")
                _, _ = h.Post(target, "outside.test", nil) // not the destination
                _, _ = h.PostForm("http://localhost@outside.test/form", nil)
                _, _ = h.NewRequest(h.MethodGet, "https://outside.test/" + path, nil)
                _, _ = h.DefaultClient.Head(`http://[2001:db8::10]:8000/`)
                _, _ = (&h.Client{Transport: &h.Transport{}}).Get(("https://outside." + "test/"))
                _, _ = n.DialTimeout("tcp",
                    "192.0.2.10:443", 0)
                _, _ = n.Dial("tcp", n.JoinHostPort("outside.test", port))
                _, _ = n.Dial("tcp", "outside.test:" + port)
                _, _ = n.Dial("tcp", "10.0.0.7:1234")
                _, _ = h.Get("https://\x6futside.test/")
            }
        ''')
        result = self.run_gate()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        for line, rule, host in (
            (7, "http.Get", "localhost.outside.test"),
            (9, "http.PostForm", "outside.test"),
            (10, "http.NewRequest", "outside.test"),
            (11, "http.DefaultClient.Head", "2001:db8::10"),
            (12, "http.Client.Get", "outside.test"),
            (13, "net.DialTimeout", "192.0.2.10"),
            (15, "net.Dial", "outside.test"),
            (16, "net.Dial", "outside.test"),
            (17, "net.Dial", "10.0.0.7"),
            (18, "http.Get", "outside.test"),
        ):
            with self.subTest(line=line):
                location = re.escape(f"engine-go/network.go:{line}  {rule}")
                self.assertRegex(result.stdout, rf"{location}[^\n]*'{re.escape(host)}'")
        self.assertIn("Go 违规 10 条", result.stdout)

    def test_only_reports_process_calls_that_name_downloaders(self):
        self.write_source("engine-go/process.go", '''
            package fixture
            import (
                "context"
                runner "os/exec"
            )
            var _ = runner.Command("git", "status")
            var _ = runner.Command("/usr/bin/curl", "https://outside.test/data")
            var _ = runner.CommandContext(context.Background(), "wget", "https://outside.test/data")
            var _ = runner.Command("sh", "-c", "wget https://outside.test/data")
        ''')
        result = self.run_gate()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("  engine-go/process.go:7  exec.Command（疑似子进程调用 curl）\n", result.stdout)
        self.assertIn("  engine-go/process.go:8  exec.CommandContext（疑似子进程调用 wget）\n", result.stdout)
        self.assertIn("  engine-go/process.go:9  exec.Command（疑似子进程调用 wget）\n", result.stdout)
        self.assertIn("Go 违规 3 条", result.stdout)

    def test_reports_single_alias_and_assigned_network_receivers(self):
        self.write_source("engine-go/assigned.go", '''
            package fixture
            import n "net"
            import h "net/http"
            func probe(target string) {
                client := &h.Client{}
                _, _ = client.Get("https://outside.test/")
                var dialer n.Dialer
                _, _ = dialer.Dial("tcp", "192.0.2.10:443")
                _, _ = dialer.Dial("tcp", target)
                defaultClient := h.DefaultClient
                _, _ = defaultClient.Get("https://outside.test/")
            }
        ''')
        result = self.run_gate()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("  engine-go/assigned.go:6  http.Client.Get", result.stdout)
        self.assertIn("  engine-go/assigned.go:8  net.Dialer.Dial", result.stdout)
        self.assertIn("  engine-go/assigned.go:11  http.DefaultClient.Get", result.stdout)
        self.assertIn("Go 违规 3 条", result.stdout)

    def test_reports_http_request_url_at_construction_not_at_do(self):
        self.write_source("engine-go/request.go", '''
            package fixture
            import (
                "context"
                "net/http"
            )
            func probe(ctx context.Context) {
                req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://outside.test/", nil)
                _, _ = (&http.Client{}).Do(req)
            }
        ''')
        result = self.run_gate()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("  engine-go/request.go:7  http.NewRequestWithContext", result.stdout)
        self.assertIn("Go 违规 1 条", result.stdout)


if __name__ == "__main__":
    unittest.main()
