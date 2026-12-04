package report

import (
	"strings"
	"testing"
)

// 交付红线（BRAND-LANGUAGE.md §1）：报告里不得出现借来的 Hermes 翅膀或其改写版，
// 品牌位只允许本产品自己的字标 + 套色微偏。
func TestRenderHTMLHasBrandNotBorrowedMark(t *testing.T) {
	out := RenderHTML(&Result{})
	if !strings.Contains(out, `class="brand-word"`) {
		t.Fatal("封面缺少 brand-word 品牌字标")
	}
	for _, bad := range []string{"catalog-wing", "--wing-mask", "color-dodge", `class="wing"`, "<svg", "<img"} {
		if strings.Contains(out, bad) {
			t.Fatalf("报告里仍残留借来的翅膀痕迹: %s", bad)
		}
	}
}

// 视觉语言落地断言：字标 / 套色横线 / 刻线窄带 / 等宽数字 / 严重度点，缺一个就说明设计被改回去了。
func TestRenderHTMLKeepsBrandLanguage(t *testing.T) {
	out := RenderHTML(&Result{})
	for _, want := range []string{
		`class="brand-rule"`,
		`class="band"`,
		`class="kicker"`,
		`class="sev s-`,
		`--row:34px;--row-head:28px`,
		`font:14px/1.55`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("品牌语言缺失: %s", want)
		}
	}
}

func TestRenderHTMLUsesPaperDefaultAndBlackPrint(t *testing.T) {
	out := RenderHTML(&Result{})
	for _, want := range []string{
		`--bg:#f6f4ef`,
		`--ink:#12141a`,
		`--line:rgba(18,20,26,.16)`,
		`--plate:#1e05e6`,
		`mix-blend-mode:multiply`,
		`opacity:.22`,
		`rgba(18,20,26,.08)`,
		`border-top:1px solid rgba(18,20,26,.08)`,
		`--sev-red:#6c080d`,
		`--sev-green:#3a6d0d`,
		`.sev.s-critical,.sev.s-high,.sev.s-medium,.sev.s-low{color:var(--ink-2)}`,
		`.sev.s-critical i,.sev.s-high i{background:var(--sev-red)}`,
		`.sev.s-medium i{background:var(--sev-green)}`,
		`.badge.critical,.badge.high,.badge.medium,.badge.low{color:var(--ink-2)}`,
		`.badge.critical::before,.badge.high::before{background:var(--sev-red)}`,
		`.badge.medium::before{background:var(--sev-green)}`,
		`.muted{color:var(--ink-2)}`,
		`@media print`,
		`body{background:#fff;color:#12141a}`,
		`.brand-word::before,.brand-word::after{display:none}`,
		`.brand-rule::before,.brand-rule::after{display:none}`,
		`.band{display:none}`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("纸本默认样式缺失: %s", want)
		}
	}
	if strings.Contains(out, `--bg:#0b0d12`) || strings.Contains(out, `--surface-1:#0c0e15`) {
		t.Fatal("屏幕端仍残留深色默认底")
	}
}
