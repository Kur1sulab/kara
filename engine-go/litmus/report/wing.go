package report

import (
	_ "embed"
	"encoding/base64"
	"strings"
)

// Wing 设计语言（products-design/wing-language）在报告里的唯一落点：
// 封面一次性使用的蚀刻翅膀。素材派生自 wing.svg 的基础剪影层（见 assets/wing-mask.svg 头部注释），
// 这里只负责把它变成内联 data URI——报告必须自包含，双击可看、断网可看、不走外链。
//
//go:embed assets/wing-mask.svg
var wingSVG []byte

// wingMask 是 CSS 里 --wing-mask 的取值。base64 而非百分号编码：
// SVG 里全是引号/尖括号/`#`，百分号编码既要逐字符替换又容易在模板串里漏掉。
var wingMask = "url(data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(wingSVG) + ")"

// wingBlue 同一份剪影的蓝色版本：打印时不做 mask，直接把 SVG 当背景图铺上去。
// 为什么要两套：纸面走的是 PDF 矢量通道，CSS mask 会被栅格化成低分辨率蒙版，
// 羽缘的细缝会糊死、只留一团实心色块（实测）。背景图是矢量，能保住羽缘。
var wingBlue = "url(data:image/svg+xml;base64," +
	base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(string(wingSVG), `fill="#fff"`, `fill="#0000f2"`))) + ")"

// wingMarkup 三层同图：本体 + 绿/红套色偏移各一层（偏移量与混合模式在 CSS 里）。
// 一屏只出现一次，这里也只被 RenderHTML 的封面引用一次。
const wingMarkup = `<div class="wing" aria-hidden="true"><i></i><i></i><i></i></div>`

// fillWing 把 CSS 占位符换成 data URI。占位而不是直接把 10KB 字面量塞进常量串，
// 是为了让 cssHead 保持可读、可 diff。
func fillWing(css string) string {
	css = strings.ReplaceAll(css, "__WING__", wingMask)
	return strings.ReplaceAll(css, "__WING_BLUE__", wingBlue)
}
