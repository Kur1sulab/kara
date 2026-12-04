package parity_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kur1sulab/kara/engine-go/apiunauth"
	"github.com/Kur1sulab/kara/engine-go/internal/parity"
	"github.com/Kur1sulab/kara/engine-go/mockweb"
	"github.com/Kur1sulab/kara/engine-go/paths"
)

const (
	samplesDir = "../../docs/parity-samples"
	testdata   = "testdata"
)

// ── 工具 ──

// capture 把一次现跑的标准输出抓进内存（现跑产物只落在 t.TempDir，不污染仓库）。
func capture(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	os.Stdout = old
	return <-done
}

// pick 从现跑 stdout 里挑判定行：对拍比的是判定（计数/措辞），不是进度噪声。
func pick(t *testing.T, out string, prefixes ...string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		for _, p := range prefixes {
			if strings.HasPrefix(line, p) {
				return parity.NormalizeOutPath(line)
			}
		}
	}
	t.Fatalf("现跑输出里没有判定行（找 %v）：\n%s", prefixes, out)
	return ""
}

func readJSONL(t *testing.T, name string) []parity.Record {
	t.Helper()
	recs, err := parity.DecodeRecords(mustRead(t, filepath.Join(testdata, name)))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return recs
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读 %s: %v", path, err)
	}
	return b
}

func encodeRecords(t *testing.T, recs []parity.Record) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			t.Fatalf("encode: %v", err)
		}
	}
	return buf.Bytes()
}

func indexOf(t *testing.T, recs []parity.Record, scenario, stream string) int {
	t.Helper()
	for i, r := range recs {
		if r.Scenario == scenario && r.Stream == stream {
			return i
		}
	}
	t.Fatalf("golden 里找不到 %s/%s", scenario, stream)
	return -1
}

// ── 正向：golden 与现跑 Go 输出逐条一致 ──

// TestParityGoMatchesArchivedPython 是这条对拍的真正入口：
// golden 来自 2026-10-07 的 Python↔Go 双列留证（py 列），actual 由当前 Go 引擎
// 打 mockweb 回环现跑产生。全程不联网、不启动 Python 进程。
func TestParityGoMatchesArchivedPython(t *testing.T) {
	golden := readJSONL(t, "mock_matrix.jsonl")
	srv := mockweb.New()
	defer srv.Close()
	outDir := t.TempDir()

	var actual []parity.Record
	for _, r := range golden {
		if r.Scenario == "" {
			t.Fatalf("golden 记录缺 scenario：%+v", r)
		}
	}
	for _, scenario := range scenariosOf(golden) {
		base := srv.URL + "/" + scenario
		apiOut := capture(t, func() {
			if _, err := apiunauth.RunAPI(base, outDir, false); err != nil {
				t.Errorf("api %s: %v", scenario, err)
			}
		})
		actual = append(actual, parity.Record{
			Scenario: scenario, Stream: "api",
			Message: pick(t, apiOut, "[+] 探测完成", "[*] 探测完成"),
		})
		pathOut := capture(t, func() {
			if _, err := paths.RunPaths(base, outDir); err != nil {
				t.Errorf("paths %s: %v", scenario, err)
			}
		})
		actual = append(actual, parity.Record{
			Scenario: scenario, Stream: "paths",
			Message: pick(t, pathOut, "[+] 敏感路径探测完成"),
		})
	}

	if err := parity.Compare(encodeRecords(t, golden), encodeRecords(t, actual)); err != nil {
		t.Fatalf("Python↔Go 对拍不一致：\n%v", err)
	}
	if len(actual) != len(golden) {
		t.Fatalf("记录数：golden %d, actual %d", len(golden), len(actual))
	}
	t.Logf("对拍通过：%d 个场景 × api/paths = %d 条记录（golden 2026-10-07 留证，actual 本次 Go 现跑）",
		len(scenariosOf(golden)), len(actual))
}

func scenariosOf(recs []parity.Record) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range recs {
		if r.Scenario != "" && !seen[r.Scenario] {
			seen[r.Scenario] = true
			out = append(out, r.Scenario)
		}
	}
	return out
}

// ── 反向用例：绿必须是真绿 ──

// ① 完全一致 → 绿
func TestParityCleanGoldenIsGreen(t *testing.T) {
	for _, name := range fixtureFiles(t) {
		b := mustRead(t, filepath.Join(testdata, name))
		if err := parity.Compare(b, b); err != nil {
			t.Fatalf("%s 自比对应通过，实际：%v", name, err)
		}
	}
}

// ② 少一条 → 红，且点名少的是哪一条（场景 + 流）
func TestParityRejectsMissingRecord(t *testing.T) {
	recs := readJSONL(t, "mock_matrix.jsonl")
	drop := indexOf(t, recs, "empty", "paths") // 删中间一条，不是末尾——逼它按身份点名
	got := append(append([]parity.Record{}, recs[:drop]...), recs[drop+1:]...)

	err := parity.Compare(encodeRecords(t, recs), encodeRecords(t, got))
	if err == nil {
		t.Fatal("少一条必须红，实际通过了")
	}
	msg := err.Error()
	for _, want := range []string{"record count", "missing record", "scenario=empty", "stream=paths"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("报错没点名 %q：%v", want, err)
		}
	}
	t.Logf("少一条的报错（应含点名）：%v", err)
}

// ③ 字段差异 → 红，且点名哪一条的哪个字段
func TestParityRejectsFieldDifference(t *testing.T) {
	raw := mustRead(t, filepath.Join(testdata, "mock_matrix.jsonl"))
	// 把 real 场景 api 流的「存活复验通过 5 个」改成 4 个：计数漂移，措辞不变。
	drifted := bytes.Replace(raw,
		[]byte("存活复验通过 5 个"), []byte("存活复验通过 4 个"), 1)
	if bytes.Equal(drifted, raw) {
		t.Fatal("替换没生效：golden 里的原句变了？")
	}

	err := parity.Compare(raw, drifted)
	if err == nil {
		t.Fatal("字段漂移必须红，实际通过了")
	}
	msg := err.Error()
	for _, want := range []string{"record ", "scenario=real", "stream=api", "$.message"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("报错没点名 %q：%v", want, err)
		}
	}
	t.Logf("字段漂移的报错（应含点名）：%v", err)
}

// ── 来源守卫：fixture 只能由留证生成，不许手改 ──

func TestParityFixturesAreDerivedFromArchive(t *testing.T) {
	gen := func(name string) []byte {
		t.Helper()
		src := mustRead(t, filepath.Join(samplesDir, name))
		var recs []parity.Record
		if strings.HasPrefix(name, "mock_matrix") {
			recs = parity.ParseMatrixText(string(src))
		} else {
			recs = parity.ParseStdoutText(strings.TrimSuffix(name, "_stdout.txt"), string(src))
		}
		if len(recs) == 0 {
			t.Fatalf("%s 解析出 0 条", name)
		}
		return encodeRecords(t, recs)
	}
	for _, name := range fixtureFiles(t) {
		if name == "PROVENANCE.md" {
			continue
		}
		sample := strings.TrimSuffix(name, ".jsonl") + ".txt"
		if name == "mock_matrix.jsonl" {
			sample = "mock_matrix_7scenarios.txt"
		} else {
			// 单侧 stdout 留证的文件名带 _stdout 后缀，fixture 名去掉了它。
			sample = strings.TrimSuffix(name, ".jsonl") + "_stdout.txt"
		}
		fixture := mustRead(t, filepath.Join(testdata, name))
		body := stripComments(fixture)
		if want := gen(sample); !bytes.Equal(body, want) {
			t.Fatalf("%s 与留证 %s 对不上：fixture 被手改过？重新 go generate ./internal/parity\n"+
				"fixture %d 字节 / 留证重放 %d 字节", name, sample, len(body), len(want))
		}
	}
}

func stripComments(b []byte) []byte {
	var out bytes.Buffer
	for _, line := range bytes.Split(b, []byte("\n")) {
		if len(line) > 0 && line[0] == '#' {
			continue
		}
		if len(line) == 0 {
			continue
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

func fixtureFiles(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(testdata)
	if err != nil {
		t.Fatalf("读 testdata: %v", err)
	}
	var out []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".jsonl") {
			out = append(out, e.Name())
		}
	}
	if len(out) == 0 {
		t.Fatal("testdata 里没有 fixture")
	}
	return out
}
