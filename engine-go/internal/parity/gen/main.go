// 生成器：把 docs/parity-samples/ 的历史留证解析成 JSONL golden fixture。
//
// 用法（在 engine-go/ 下）：go generate ./internal/parity
//
// 它只读文本、只写 testdata/，不启动 Python、不发网络请求。
// 生成结果由 TestParityFixturesAreDerivedFromArchive 逐字节反向校验：
// 手工改 fixture 会红，必须改留证或改转换口径再重新生成。
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Kur1sulab/kara/engine-go/internal/parity"
)

// matrixSample 双列对照样本：同一个 mock 靶站的 7 个场景，py/go 两侧逐行留证。
const matrixSample = "mock_matrix_7scenarios"

// stdoutSamples 单侧原始 stdout 留证：目标站已不存在，只能当历史基线用。
var stdoutSamples = []string{
	"api_direct_lan_stdout",
	"api_r302_stdout",
	"fp_r302_stdout",
	"patchdiff_fixture_stdout",
	"paths_r302_stdout",
}

func main() {
	samples := flag.String("samples", filepath.Join("..", "..", "docs", "parity-samples"), "留证目录")
	out := flag.String("out", "testdata", "fixture 输出目录")
	flag.Parse()

	if err := run(*samples, *out); err != nil {
		fmt.Fprintf(os.Stderr, "parity fixtures: %v\n", err)
		os.Exit(1)
	}
}

func run(samplesDir, outDir string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	matrixSrc, err := os.ReadFile(filepath.Join(samplesDir, matrixSample+".txt"))
	if err != nil {
		return err
	}
	matrix := parity.ParseMatrixText(string(matrixSrc))
	if len(matrix) == 0 {
		return fmt.Errorf("%s 解析出 0 条记录，留证格式变了？", matrixSample)
	}
	if err := writeJSONL(filepath.Join(outDir, "mock_matrix.jsonl"), matrixHeader(), matrix); err != nil {
		return err
	}

	files := []manifest{{"mock_matrix.jsonl", matrixSample + ".txt", len(matrix)}}

	for _, name := range stdoutSamples {
		src, err := os.ReadFile(filepath.Join(samplesDir, name+".txt"))
		if err != nil {
			return err
		}
		sample := strings.TrimSuffix(name, "_stdout")
		recs := parity.ParseStdoutText(sample, string(src))
		file := sample + ".jsonl"
		if err := writeJSONL(filepath.Join(outDir, file), stdoutHeader(name), recs); err != nil {
			return err
		}
		files = append(files, manifest{file, name + ".txt", len(recs)})
	}

	sort.Slice(files, func(i, j int) bool { return files[i].File < files[j].File })
	return os.WriteFile(filepath.Join(outDir, "PROVENANCE.md"), []byte(provenance(files)), 0o644)
}

func matrixHeader() string {
	return `# 来源：engine-go/docs/parity-samples/mock_matrix_7scenarios.txt（2026-10-07 双引擎留证，公开脱敏版）
# 内容：mock 靶站 7 个场景（soft404 / waf / loginredirect / empty / api404 / real / fppage）× 2 条流（api / paths），
#       取留证的 py- 列作 golden；go- 列是同一次运行的对照，不入 fixture（它当时就与 py 列逐字相同）。
# 口径：行尾落盘路径归一化为 ` + "`-> <out>`" + `，判定措辞与计数不动。
# 生成：go generate ./internal/parity（离线解析，不启 python、不联网）
# 局限：这是「当时 Python 输出什么」的存档，不是「现在 Python 输出什么」。
#       Python 引擎已不在仓库，本 fixture 守的是 Go 侧判定别漂；它不能证明某个外部 Python 实现今天仍一致。
`
}

func stdoutHeader(sample string) string {
	return fmt.Sprintf(`# 来源：engine-go/docs/parity-samples/%s.txt（2026-11-18 留证，公开脱敏版）
# 内容：单侧原始 stdout，逐行存档（空行已丢弃，Line 记原始行号便于回查）。
# 口径：不归一化、不改字——这份 fixture 的价值就是历史判定原文；报告口径/等级/证据措辞被改字时能指到行。
# 生成：go generate ./internal/parity（离线解析，不启 python、不联网）
# 局限：目标站（127.0.0.1:18081 / 192.0.2.10:18082 等）已不存在，无法现跑对拍；
#       它只能挡「判定措辞被无声改动」，不能当实时一致性证明。
`, sample)
}

func writeJSONL(path, header string, recs []parity.Record) error {
	var buf bytes.Buffer
	buf.WriteString(header)
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // fixture 是给人 review 的：`-> <out>` 不该变成 \u003e
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// manifest 一份 fixture 的来源台账行。
type manifest struct {
	File    string
	Source  string
	Records int
}

func provenance(files []manifest) string {
	var b strings.Builder
	b.WriteString("# parity golden fixture 台账\n\n")
	b.WriteString("本目录由 `go generate ./internal/parity` 从 `engine-go/docs/parity-samples/` 生成，\n")
	b.WriteString("不要手改：改留证或改 `normalize.go` 的转换口径后重新生成。\n")
	b.WriteString("`TestParityFixturesAreDerivedFromArchive` 会逐字节回放，手改即红。\n\n")
	b.WriteString("| fixture | 来源留证 | 记录数 | 可现跑对拍 |\n|---|---|---|---|\n")
	for _, f := range files {
		live := "否（目标站已不存在）"
		if f.File == "mock_matrix.jsonl" {
			live = "是（mockweb 回环，TestParityGoMatchesArchivedPython）"
		}
		b.WriteString(fmt.Sprintf("| `%s` | `%s` | %d | %s |\n", f.File, f.Source, f.Records, live))
	}
	b.WriteString("\n## 边界（必须如实写在这里）\n\n")
	b.WriteString("- golden 来自**历史存档**，不是本次重新执行 Python 得到的。Python 引擎已不在仓库，\n")
	b.WriteString("  因此这套 fixture 证明的是「Go 当前输出 = 当年 Python 输出」，**不是**「Go 与今天某个 Python 实现一致」。\n")
	b.WriteString("- `mock_matrix.jsonl` 的 14 条记录可以在本机用 mockweb 回环现跑复现（不联网、不启 Python）。\n")
	b.WriteString("- 其余 5 份是单侧 stdout 存档，目标站已不存在，只能挡判定措辞漂移，不能当实时对拍。\n")
	return b.String()
}
