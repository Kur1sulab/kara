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
