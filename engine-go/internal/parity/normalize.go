// 本文件是「留证 → golden fixture」的唯一转换口径。
//
// 背景：Kara 早期是 Python 实现，Go 侧靠「同一份输入跑两边、逐行比对」保证移植正确。
// 那时的对拍结果留在了 engine-go/docs/parity-samples/（公开脱敏版），但自从 Python 引擎
// 退出仓库，对拍测试就退化成一条 skip —— 宣称的「Python↔Go 一致」没人看门了。
//
// 现在的做法：把留证解析成 JSONL golden fixture（离线、可复现、可 review），
// 测试不再启动 Python、不再联网，只拿当前 Go 输出和 golden 比。转换口径写在这里，
// 生成器（gen/）和守卫测试（parity_test.go）共用同一份实现，避免两边各写一套解析。
package parity

import (
	"regexp"
	"strings"
)

// Record 一条对拍记录。字段刻意保持扁平：golden 是给人 review 的，
// 嵌套结构一深就看不出「哪一行变了」。
type Record struct {
	// Scenario 场景名（mock 矩阵样本）；原始 stdout 样本用 Sample 区分。
	Scenario string `json:"scenario,omitempty"`
	// Sample 样本文件名（不带扩展名），如 paths_r302。
	Sample string `json:"sample,omitempty"`
	// Stream 数据流：api / paths（矩阵样本），或 stdout（原始留证）。
	Stream string `json:"stream"`
	// Line 原始留证里的行号（仅 stdout 样本记录，便于回查）。
	Line int `json:"line,omitempty"`
	// Message 归一化后的一行输出。
	Message string `json:"message"`
}

// matrixLine 匹配 docs/parity-samples/mock_matrix_7scenarios.txt 的双列留证：
//
//	[soft404]
//	  py-api:    [*] 探测完成：...
//	  go-api:    [*] 探测完成：...
var matrixLine = regexp.MustCompile(`^(py|go)-(api|paths):\s+(.*)$`)

// scenarioLine 匹配矩阵样本的场景头：[soft404]
var scenarioLine = regexp.MustCompile(`^\[([A-Za-z0-9_-]+)\]$`)

// outPathSuffix 匹配判定行尾的落盘路径：`-> C:\<user>\yata\out\...\paths.json`。
// 留证跨机器（Windows 用户名/盘符）、现跑跨目录（t.TempDir），只有归一化才能比。
var outPathSuffix = regexp.MustCompile(`\s*->\s+\S.*$`)

// NormalizeOutPath 把一行输出里的落盘路径抹成 `-> <out>`。
// 只动路径，判定措辞与计数一个字节都不改——那是这条对拍真正要守的东西。
func NormalizeOutPath(line string) string {
	return outPathSuffix.ReplaceAllString(strings.TrimRight(line, " \t\r"), " -> <out>")
}

// ParseMatrixText 解析双列留证。只取 py- 列作 golden：
// 留证的意义是「Python 当时输出什么」，go- 列是同一次运行的对照记录。
// 返回顺序 = 文件顺序（场景 × api,paths），与留证可逐行对照。
func ParseMatrixText(src string) []Record {
	var out []Record
	scenario := ""
	for _, raw := range strings.Split(src, "\n") {
		line := strings.TrimRight(raw, "\r")
		if m := scenarioLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			scenario = m[1]
			continue
		}
		m := matrixLine.FindStringSubmatch(strings.TrimLeft(line, " "))
		if m == nil || m[1] != "py" {
			continue
		}
		out = append(out, Record{
			Scenario: scenario,
			Stream:   m[2],
			Message:  NormalizeOutPath(m[3]),
		})
	}
	return out
}

// ParseStdoutText 把一份原始 stdout 留证按行拆成记录（空行丢弃）。
// 这类样本的目标站已不存在，无法现跑对拍，价值在于「历史判定原文」的回归基线：
// 报告口径、等级、证据措辞一旦被后人改字，guard 测试立刻能指到第几行。
func ParseStdoutText(sample, src string) []Record {
	var out []Record
	n := 0
	for _, raw := range strings.Split(src, "\n") {
		line := strings.TrimRight(raw, "\r")
		n++
		if strings.TrimSpace(line) == "" {
			continue
		}
		out = append(out, Record{Sample: sample, Stream: "stdout", Line: n, Message: line})
	}
	return out
}
