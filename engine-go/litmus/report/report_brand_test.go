package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kur1sulab/kara/engine-go/litmus/model"
)

// 视觉语言已从 Wing/纸本整层切换到 Apple Glass（设计稿 R5/R6）。
// 这些反向断言守着 "不得把被替代的 Wing/artex 桥接抄回来" 这条线，不删除。

func TestRenderHTMLHasKARATextBrandNotBorrowedMark(t *testing.T) {
	out := RenderHTML(&Result{})
	if !strings.Contains(out, `class="brand-name">KARA<`) {
		t.Fatal("封面缺少 KARA 纯文本品牌字标")
	}
	for _, bad := range []string{
		"wing.svg", "--wing-", ".wing", "catalog-wing", "--wing-mask", "color-dodge",
		"brand-rule", "brand-word", "fringe", "--plate", "mix-blend-mode",
		"<svg", "<img",
	} {
		if strings.Contains(out, bad) {
			t.Fatalf("报告里仍残留 Wing/纸本桥接痕迹: %s", bad)
		}
	}
}

func TestRenderHTMLUsesAppleGlassTokenContract(t *testing.T) {
	out := RenderHTML(&Result{})
	for _, want := range []string{
		`data-theme="dark"`,
		`--glass-bg:#0B0D12`,
		`--glass-panel:rgba(22,25,32,.68)`,
		`--glass-panel-strong:rgba(28,32,41,.82)`,
		`--glass-panel-solid:#171B24`,
		`--glass-line:rgba(242,244,248,.14)`,
		`--glass-line-strong:rgba(242,244,248,.28)`,
		`--glass-text:#F2F4F8`,
		`--glass-muted:#A8B0BE`,
		`--glass-faint:#7B8492`,
		`--glass-accent:#5AA9FF`,
		`--glass-accent-hover:#8BC4FF`,
		`--glass-inverse-text:#FFFFFF`,
		`--glass-bg:#F6F7F9`,
		`--glass-panel:rgba(255,255,255,.72)`,
		`--glass-panel-strong:rgba(255,255,255,.90)`,
		`--glass-panel-solid:#FFFFFF`,
		`--glass-line:rgba(17,24,39,.16)`,
		`--glass-line-strong:rgba(17,24,39,.30)`,
		`--glass-text:#111827`,
		`--glass-muted:#4B5563`,
		`--glass-faint:#5B6472`,
		`--glass-accent:#0B5CCC`,
		`--glass-accent-hover:#08479D`,
		`backdrop-filter:blur(20px)`,
		`border-radius:16px`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("报告缺少 Apple Glass 契约 %q", want)
		}
	}
}

func TestRenderHTMLHasPureBackgroundNoGradientOrGlow(t *testing.T) {
	out := RenderHTML(&Result{})
	for _, bad := range []string{"linear-gradient", "radial-gradient", "text-shadow", "conic-gradient", "drop-shadow"} {
		if strings.Contains(out, bad) {
			t.Fatalf("报告出现渐变/发光装饰: %s", bad)
		}
	}
}

func TestRenderHTMLThemeToggleIsRealAndPersistent(t *testing.T) {
	out := RenderHTML(&Result{})
	for _, want := range []string{`id="theme-toggle"`, `kara-report-theme`, `localStorage.setItem`, `localStorage.getItem`, `setAttribute("data-theme"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("报告主题切换未接真实 localStorage 逻辑: %s", want)
		}
	}
}

func TestRenderHTMLKeepsDesktopDensity(t *testing.T) {
	out := RenderHTML(&Result{})
	for _, want := range []string{
		`class="sev s-`,
		`--row:34px;--row-head:28px`,
		`font:14px/1.55`,
		`font-variant-numeric:tabular-nums`,
		`overflow-wrap:anywhere`,
		`@media print`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("桌面信息密度契约缺失: %s", want)
		}
	}
}

// reportTestResult is a non-empty run: one high finding with evidence/repro/
// impact/fix, plus coverage rows (one skipped with a reason, one measured).
func reportTestResult() *Result {
	return &Result{
		RunID:   42,
		Opts:    map[string]interface{}{"intensity": "standard", "ports": "1-1000", "threads": 16},
		Elapsed: 12.0,
		Findings: []*model.Finding{{
			ID: "F-001", Check: "tls", Name: "TLS 1.0 可协商", Severity: "high",
			Target: "https://10.20.8.14:8443", Host: "10.20.8.14", Port: 8443, Scheme: "https",
			Category: "crypto", Level: "高危", Confidence: "已确认",
			Time:     "2026-12-17T10:00:00+08:00",
			Evidence: "SYNTHETIC_TLS_HANDSHAKE_EVIDENCE",
			Repro:    "kara litmus replay -u https://10.20.8.14:8443",
			Impact:   "可降级到 TLS 1.0",
			Fix:      "禁用 TLS 1.0/1.1",
			PoC:      "poc/tls10",
			RawRef:   "evidence/raw/r1.txt 第 9 行",
		}},
		Coverage: []*model.Coverage{
			{Target: "10.20.8.14", Category: "tls", Item: "TLS 1.1", State: "skip", Reason: "SYNTHETIC_COVERAGE_SKIP_REASON", Count: 0, Time: "2026-12-17T10:00:00+08:00"},
			{Target: "10.20.8.14", Category: "http", Item: "目录枚举", State: "ok", Reason: "", Count: 2, Time: "2026-12-17T10:00:00+08:00"},
		},
	}
}

func TestRenderHTMLWithRealFindingsAndCoverageKeepsGlass(t *testing.T) {
	out := RenderHTML(reportTestResult())
	for _, want := range []string{
		`class="brand-name">KARA<`,
		`data-theme="dark"`,
		`--glass-bg:#0B0D12`,
		`--glass-bg:#F6F7F9`,
		`backdrop-filter:blur(20px)`,
		`border-radius:16px`,
		`class="sev s-high"`,
		`class='badge high'`,
		"F-001", "TLS 1.0 可协商", "https://10.20.8.14:8443",
		"SYNTHETIC_TLS_HANDSHAKE_EVIDENCE", "kara litmus replay -u https://10.20.8.14:8443",
		"可降级到 TLS 1.0", "禁用 TLS 1.0/1.1", "poc/tls10", "evidence/raw/r1.txt 第 9 行",
		"TLS 1.1", "SYNTHETIC_COVERAGE_SKIP_REASON", "目录枚举",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("non-empty report missing %q", want)
		}
	}
	for _, bad := range []string{"wing.svg", "--wing-", ".wing", "brand-rule", "brand-word", "linear-gradient", "radial-gradient", "text-shadow", "<svg", "<img"} {
		if strings.Contains(out, bad) {
			t.Fatalf("non-empty report carries superseded visual bridge %q", bad)
		}
	}
}

func TestWriteReportsWritesGlassReportWithRealContent(t *testing.T) {
	dir := t.TempDir()
	paths, err := WriteReports(reportTestResult(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{paths.Markdown, paths.HTML, paths.JSON} {
		info, err := os.Stat(path)
		if err != nil || info.Size() == 0 {
			t.Fatalf("WriteReports did not produce %s: %v", filepath.Base(path), err)
		}
	}
	html, err := os.ReadFile(paths.HTML)
	if err != nil {
		t.Fatal(err)
	}
	out := string(html)
	if len(out) < 8000 {
		t.Fatalf("report.html suspiciously small (%d bytes)", len(out))
	}
	for _, want := range []string{
		`class="brand-name">KARA<`, `border-radius:16px`, `backdrop-filter:blur(20px)`,
		"F-001", "TLS 1.0 可协商", "SYNTHETIC_TLS_HANDSHAKE_EVIDENCE", "SYNTHETIC_COVERAGE_SKIP_REASON",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("written report.html missing %q", want)
		}
	}
	md, err := os.ReadFile(paths.Markdown)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "TLS 1.0 可协商") {
		t.Fatalf("written report.md lost the finding:\n%s", md)
	}
}
