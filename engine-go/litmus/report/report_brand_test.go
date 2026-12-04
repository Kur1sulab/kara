package report

import (
	"strings"
	"testing"
)

// 交付红线（DESIGN-LANGUAGE.md §1）：报告里不得出现借来的 Hermes 翅膀或其改写版，
// 品牌位只允许本产品自己的字标 + 套色微偏。
func TestRenderHTMLHasBrandNotBorrowedMark(t *testing.T) {
	out := RenderHTML(&Result{})
	if !strings.Contains(out, `class="brand-word"`) {
		t.Fatal("封面缺少 brand-word 品牌字标")
	}
	for _, bad := range []string{"catalog-wing", "--wing-mask", "color-dodge", `class="wing"`} {
		if strings.Contains(out, bad) {
			t.Fatalf("报告里仍残留借来的翅膀痕迹: %s", bad)
		}
	}
}
