package report

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Kur1sulab/kara/engine-go/litmus/model"
)

// Readability contract for the static Apple Glass report: the layout stays
// restrained (no full-viewport cover, no hero-sized headings), dense
// findings/coverage stay fully rendered, body text uses high-contrast tokens
// in both themes, and print rules stay readable on white paper.

const denseFindingCount = 12

func denseReportResult() *Result {
	sevs := model.Severities
	fs := make([]*model.Finding, 0, denseFindingCount)
	for i := 0; i < denseFindingCount; i++ {
		n := i + 1
		host := fmt.Sprintf("10.20.8.%d", 10+i%4)
		f := &model.Finding{
			ID:         fmt.Sprintf("D-%03d", n),
			Check:      "dense",
			Name:       fmt.Sprintf("密集发现 %02d", n),
			Severity:   sevs[i%len(sevs)],
			Target:     fmt.Sprintf("https://%s:8443/finding/%d", host, n),
			Host:       host,
			Port:       8443,
			Scheme:     "https",
			Category:   "web",
			Level:      "L2",
			Confidence: "已确认",
			Time:       "2026-12-17T10:00:00+08:00",
			Evidence:   fmt.Sprintf("DENSE_EVIDENCE_%02d <script>alert(1)</script>", n),
			Repro:      fmt.Sprintf("kara litmus replay -u https://%s:8443/finding/%d", host, n),
			Impact:     fmt.Sprintf("DENSE_IMPACT_%02d", n),
			Fix:        fmt.Sprintf("DENSE_FIX_%02d", n),
			PoC:        fmt.Sprintf("poc/dense-%02d", n),
			RawRef:     fmt.Sprintf("evidence/raw/dense-%02d.txt 第 %d 行", n, n+6),
		}
		if n == 2 {
			f.Extra = map[string]interface{}{"rpc_shares": []interface{}{
				map[string]interface{}{"name": "share-dense", "type": "disk", "remark": "anonymous"},
			}}
		}
		if n == 3 {
			f.Creds = []model.Cred{*model.NewCred("smb", host, 445, "svc", "DENSE_CRED_SECRET_VALUE", "password", "dense", "note")}
		}
		fs = append(fs, f)
	}
	return &Result{
		RunID:    4242,
		Opts:     map[string]interface{}{"intensity": "standard", "ports": "top1000", "threads": 64},
		Elapsed:  128.4,
		Findings: fs,
		Coverage: []*model.Coverage{
			{Target: "10.20.8.10", Category: "web", Item: "DENSE_COV_OK_1", State: "ok", Count: 3},
			{Target: "10.20.8.11", Category: "web", Item: "DENSE_COV_OK_2", State: "ok", Count: 0},
			{Target: "10.20.8.12", Category: "tls", Item: "DENSE_COV_SKIP", State: "skip", Reason: "DENSE_SKIP_REASON", Count: 0},
			{Target: "10.20.8.13", Category: "smb", Item: "DENSE_COV_NA", State: "na", Reason: "DENSE_NA_REASON", Count: 0},
		},
		Diff: &Diff{
			New:   []DiffItem{{"id": "DIFF-NEW", "name": "DENSE_DIFF_NEW", "target": "10.20.8.10"}},
			Still: []DiffItem{{"id": "DIFF-STILL", "name": "DENSE_DIFF_STILL", "target": "10.20.8.11"}},
			Fixed: []DiffItem{{"id": "DIFF-FIXED", "name": "DENSE_DIFF_FIXED", "target": "10.20.8.12"}},
		},
	}
}

func reportStyle(t *testing.T, html string) string {
	t.Helper()
	start := strings.Index(html, "<style>")
	end := strings.Index(html, "</style>")
	if start < 0 || end < start {
		t.Fatal("report HTML missing <style> block")
	}
	return html[start+len("<style>") : end]
}

func cssRule(t *testing.T, css, selector string) string {
	t.Helper()
	needle := selector + "{"
	i := strings.Index(css, needle)
	if i < 0 {
		t.Fatalf("CSS missing rule %s", needle)
	}
	rest := css[i+len(needle):]
	j := strings.Index(rest, "}")
	if j < 0 {
		t.Fatalf("CSS rule %s unclosed", needle)
	}
	return rest[:j]
}

func printCSS(t *testing.T, html string) string {
	t.Helper()
	css := reportStyle(t, html)
	i := strings.Index(css, "@media print{")
	if i < 0 {
		t.Fatal("report CSS missing @media print block")
	}
	return css[i:]
}

func TestRenderHTMLRestrainedCoverAndHeadings(t *testing.T) {
	out := RenderHTML(&Result{})
	css := reportStyle(t, out)

	cover := cssRule(t, css, ".cover")
	for _, bad := range []string{"min-height", "100vh", "display:flex"} {
		if strings.Contains(cover, bad) {
			t.Fatalf("cover still uses an oversized first-screen layout (%s): %s", bad, cover)
		}
	}
	for _, bad := range []string{"100vh", `class="spacer"`, `.spacer{`, `class="kicker"`, `.kicker{`} {
		if strings.Contains(out, bad) {
			t.Fatalf("report still carries dramatic first-screen decoration: %s", bad)
		}
	}
	h1 := cssRule(t, css, "h1")
	if !strings.Contains(h1, "font-size:28px") || !strings.Contains(h1, "line-height:1.2") {
		t.Fatalf("h1 should be restrained 28px/1.2, got: %s", h1)
	}
	brand := cssRule(t, css, ".cover .brand-name")
	if !strings.Contains(brand, "font-size:24px") {
		t.Fatalf("cover brand should be restrained 24px, got: %s", brand)
	}
	h2 := cssRule(t, css, "h2")
	if strings.Contains(h2, "margin:52px") || !strings.Contains(h2, "margin:34px 0 12px") {
		t.Fatalf("section headings still carry oversized top space: %s", h2)
	}
	// Desktop density and brand contract stay intact.
	for _, want := range []string{`class="brand-name">KARA<`, `--row:34px;--row-head:28px`, `font:14px/1.55`, `border-radius:16px`, `backdrop-filter:blur(20px)`} {
		if !strings.Contains(out, want) {
			t.Fatalf("restrained pass dropped existing contract %q", want)
		}
	}
}

// parseThemeTokens reads one custom-property block (dark root or light override).
func parseThemeTokens(t *testing.T, css, prefix string) map[string]string {
	t.Helper()
	i := strings.Index(css, prefix)
	if i < 0 {
		t.Fatalf("CSS missing token block %q", prefix)
	}
	rest := css[i+len(prefix):]
	j := strings.Index(rest, "}")
	if j < 0 {
		t.Fatalf("token block %q unclosed", prefix)
	}
	out := map[string]string{}
	for _, decl := range strings.Split(rest[:j], ";") {
		decl = strings.TrimSpace(decl)
		if !strings.HasPrefix(decl, "--") {
			continue
		}
		k, v, ok := strings.Cut(decl, ":")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func parseColor(t *testing.T, v string) (r, g, b, a float64) {
	t.Helper()
	if strings.HasPrefix(v, "#") {
		h := strings.TrimPrefix(v, "#")
		if len(h) == 3 {
			h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
		}
		if len(h) != 6 {
			t.Fatalf("unsupported hex color %q", v)
		}
		n, err := strconv.ParseUint(h, 16, 32)
		if err != nil {
			t.Fatalf("bad hex color %q: %v", v, err)
		}
		return float64(n>>16&0xff) / 255, float64(n>>8&0xff) / 255, float64(n&0xff) / 255, 1
	}
	if strings.HasPrefix(v, "rgba(") || strings.HasPrefix(v, "rgb(") {
		body := strings.TrimPrefix(v, "rgb")
		body = strings.TrimPrefix(body, "a")
		body = strings.TrimPrefix(body, "(")
		body = strings.TrimSuffix(body, ")")
		parts := strings.Split(body, ",")
		if len(parts) != 3 && len(parts) != 4 {
			t.Fatalf("bad rgb color %q", v)
		}
		vals := make([]float64, len(parts))
		for i, p := range parts {
			p = strings.TrimSpace(p)
			if i == 3 {
				f, err := strconv.ParseFloat(p, 64)
				if err != nil {
					t.Fatalf("bad alpha in %q: %v", v, err)
				}
				vals[i] = f
				continue
			}
			n, err := strconv.Atoi(p)
			if err != nil {
				t.Fatalf("bad channel in %q: %v", v, err)
			}
			vals[i] = float64(n) / 255
		}
		a = 1
		if len(vals) == 4 {
			a = vals[3]
		}
		return vals[0], vals[1], vals[2], a
	}
	t.Fatalf("unsupported color %q", v)
	return 0, 0, 0, 0
}

func compositeColor(t *testing.T, fg, bg string) (r, g, b float64) {
	t.Helper()
	fr, fg2, fb, fa := parseColor(t, fg)
	br, bg2, bb, _ := parseColor(t, bg)
	return fr*fa + br*(1-fa), fg2*fa + bg2*(1-fa), fb*fa + bb*(1-fa)
}

func luminance(r, g, b float64) float64 {
	conv := func(c float64) float64 {
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*conv(r) + 0.7152*conv(g) + 0.0722*conv(b)
}

func contrastWithSurface(t *testing.T, fg string, surfaceR, surfaceG, surfaceB float64) float64 {
	t.Helper()
	r, g, b, _ := parseColor(t, fg)
	l1 := luminance(r, g, b)
	l2 := luminance(surfaceR, surfaceG, surfaceB)
	if l2 > l1 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

func TestRenderHTMLReadableTextContrastInDarkAndLight(t *testing.T) {
	out := RenderHTML(&Result{})
	css := reportStyle(t, out)
	themes := []struct {
		name   string
		prefix string
	}{
		{"dark", ":root{"},
		{"light", `:root[data-theme="light"]{`},
	}
	for _, th := range themes {
		tok := parseThemeTokens(t, css, th.prefix)
		if tok["--glass-bg"] == "" || tok["--glass-text"] == "" || tok["--glass-muted"] == "" {
			t.Fatalf("%s theme missing core tokens: %v", th.name, tok)
		}
		pr, pg, pb := compositeColor(t, tok["--glass-panel"], tok["--glass-bg"])
		if ratio := contrastWithSurface(t, tok["--glass-text"], pr, pg, pb); ratio < 10 {
			t.Fatalf("%s primary text contrast %.2f < 10 on panel", th.name, ratio)
		}
		if ratio := contrastWithSurface(t, tok["--glass-muted"], pr, pg, pb); ratio < 4.5 {
			t.Fatalf("%s muted text contrast %.2f < 4.5 on panel", th.name, ratio)
		}
		if ratio := contrastWithSurface(t, tok["--glass-faint"], pr, pg, pb); ratio < 4.5 {
			t.Fatalf("%s faint text contrast %.2f < 4.5 on panel", th.name, ratio)
		}
	}

	// Body copy, evidence, finding fields, coverage headers and tags moved to
	// the higher-contrast text/muted tokens instead of faint.
	for selector, want := range map[string]string{
		".kv":      "color:var(--glass-text)",
		"pre":      "color:var(--glass-text)",
		"thead th": "color:var(--glass-muted)",
		".tag":     "color:var(--glass-muted)",
		".meta":    "color:var(--glass-muted)",
		"footer":   "color:var(--glass-muted)",
	} {
		rule := cssRule(t, css, selector)
		if !strings.Contains(rule, want) {
			t.Fatalf("%s lost readable color contract (%s): %s", selector, want, rule)
		}
	}
	// Paragraph rhythm: finding fields and evidence get real spacing/leading.
	if kv := cssRule(t, css, ".kv"); !strings.Contains(kv, "line-height:1.65") || !strings.Contains(kv, "margin:5px 0") {
		t.Fatalf("finding fields need readable line-height and paragraph spacing: %s", kv)
	}
	if pre := cssRule(t, css, "pre"); !strings.Contains(pre, "line-height:1.68") && !strings.Contains(pre, "/1.68") {
		t.Fatalf("evidence block needs readable leading: %s", pre)
	}
}

func TestRenderHTMLDenseFindingsCoverageAndDiffContent(t *testing.T) {
	res := denseReportResult()
	out := RenderHTML(res)

	// Dense findings: every finding keeps id/name/target/evidence/repro/impact/fix/poc/rawref.
	for i := 1; i <= denseFindingCount; i++ {
		for _, want := range []string{
			fmt.Sprintf("D-%03d", i),
			fmt.Sprintf("密集发现 %02d", i),
			fmt.Sprintf("DENSE_EVIDENCE_%02d", i),
			fmt.Sprintf("kara litmus replay -u https://10.20.8.%d:8443/finding/%d", 10+(i-1)%4, i),
			fmt.Sprintf("DENSE_IMPACT_%02d", i),
			fmt.Sprintf("DENSE_FIX_%02d", i),
			fmt.Sprintf("poc/dense-%02d", i),
			fmt.Sprintf("evidence/raw/dense-%02d.txt 第 %d 行", i, i+6),
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("dense report dropped finding content %q", want)
			}
		}
	}
	if strings.Contains(out, "<script>alert(1)</script>") || !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("evidence text must stay HTML-escaped in dense report")
	}
	if !strings.Contains(out, "share-dense") {
		t.Fatal("dense report dropped share table entry")
	}
	masked := model.MaskSecret("DENSE_CRED_SECRET_VALUE", 4)
	if strings.Contains(out, "DENSE_CRED_SECRET_VALUE") {
		t.Fatal("dense report leaked unmasked credential")
	}
	if !strings.Contains(out, masked) {
		t.Fatalf("dense report credential should remain masked to 4 chars (%q)", masked)
	}

	// Coverage: all three states and their reasons survive, state dots unchanged.
	for _, want := range []string{
		"DENSE_COV_OK_1", "DENSE_COV_OK_2", "DENSE_COV_SKIP", "DENSE_SKIP_REASON",
		"DENSE_COV_NA", "DENSE_NA_REASON",
		`class="sev s-medium"`, `class="sev s-info"`, `class="sev s-low"`,
		"已测 <b>2</b> 项 · 未测 <b>1</b> 项 · 不适用 <b>1</b> 项",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("dense coverage lost %q", want)
		}
	}

	// Diff section and totals stay intact.
	for _, want := range []string{"DIFF-NEW", "DENSE_DIFF_NEW", "DIFF-FIXED", "DENSE_DIFF_FIXED", "新增 <b>1</b> · 仍在 <b>1</b> · 已修复 <b>1</b>", "<b>12</b>"} {
		if !strings.Contains(out, want) {
			t.Fatalf("dense report lost diff/total content %q", want)
		}
	}
	if strings.Contains(out, "DIFF-STILL") {
		// Renderer only lists new/fixed rows; "still" is a count. Count text must exist.
		if !strings.Contains(out, "仍在 <b>1</b>") {
			t.Fatal("still count missing")
		}
	}

	// Both theme tokens and the real toggle script stay present with dense content.
	for _, want := range []string{
		`data-theme="dark"`, `:root[data-theme="light"]`,
		`--glass-bg:#0B0D12`, `--glass-bg:#F6F7F9`,
		`id="theme-toggle"`, `kara-report-theme`, `localStorage.setItem`, `localStorage.getItem`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("dense report lost theme contract %q", want)
		}
	}
}

func TestRenderHTMLPrintRulesReadable(t *testing.T) {
	out := RenderHTML(denseReportResult())
	print := printCSS(t, out)
	for _, want := range []string{
		"--glass-text:#111827",
		"--glass-muted:#374151",
		"--glass-faint:#4B5563",
		"background:#fff",
		"color:#111827",
		".theme-toggle{display:none}",
		"backdrop-filter:none",
		"thead{display:table-header-group}",
		"break-inside:avoid",
	} {
		if !strings.Contains(print, want) {
			t.Fatalf("print rules missing readable contract %q", want)
		}
	}
	// Compact cover must not burn a whole first page or bring back full-height space.
	if strings.Contains(print, "break-after:page") {
		t.Fatal("print still forces the compact cover to fill a page of its own")
	}
	cover := cssRule(t, print, ".cover")
	if strings.Contains(cover, "min-height") || strings.Contains(cover, "100vh") {
		t.Fatalf("print cover keeps full-screen whitespace: %s", cover)
	}
	body := cssRule(t, print, "body")
	if strings.Contains(body, "font-size:14px") || !strings.Contains(body, "font-size:11pt") {
		t.Fatalf("print body should use readable 11pt text: %s", body)
	}
	if strings.Contains(print, "linear-gradient") || strings.Contains(print, "text-shadow") {
		t.Fatal("print rules must not reintroduce decorative effects")
	}
}

func TestWriteReportsDensePreservesDataShape(t *testing.T) {
	dir := t.TempDir()
	paths, err := WriteReports(denseReportResult(), dir)
	if err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(paths.HTML)
	if err != nil {
		t.Fatal(err)
	}
	if string(html) != RenderHTML(denseReportResult()) {
		t.Fatal("written report.html differs from RenderHTML output")
	}
	for i := 1; i <= denseFindingCount; i++ {
		if !strings.Contains(string(html), fmt.Sprintf("D-%03d", i)) {
			t.Fatalf("written report.html missing D-%03d", i)
		}
	}
	raw, err := os.ReadFile(paths.JSON)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("findings.json invalid: %v", err)
	}
	for _, key := range []string{"run_id", "opts", "elapsed", "findings", "coverage", "diff"} {
		if _, ok := payload[key]; !ok {
			t.Fatalf("findings.json lost top-level key %q", key)
		}
	}
	if got := len(payload["findings"].([]interface{})); got != denseFindingCount {
		t.Fatalf("findings.json findings count = %d, want %d", got, denseFindingCount)
	}
	if got := len(payload["coverage"].([]interface{})); got != 4 {
		t.Fatalf("findings.json coverage count = %d, want 4", got)
	}
	md, err := os.ReadFile(paths.Markdown)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "D-012") || !strings.Contains(string(md), "DENSE_SKIP_REASON") {
		t.Fatal("report.md lost dense findings/coverage content")
	}
	if _, err := os.Stat(filepath.Join(dir, "report.html")); err != nil {
		t.Fatal(err)
	}
}
