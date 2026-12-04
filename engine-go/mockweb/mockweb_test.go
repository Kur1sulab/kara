package mockweb

import (
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// updateGolden 重录 mock 常量存档：go test ./mockweb -run TestMockConstantsGolden -update-mock-golden
var updateGolden = flag.Bool("update-mock-golden", false, "重录 testdata/mock_constants_golden.json")

// TestScenarios 纯 Go 结构测试：各场景路由/状态码/内容片段（不依赖 python）。
func TestScenarios(t *testing.T) {
	srv := New()
	defer srv.Close()
	// 不跟随重定向的客户端（默认 client 会跟到重定向环耗尽报错）
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	get := func(path string) (*http.Response, string) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	if resp, body := get("/soft404/anything"); resp.StatusCode != 200 || !strings.Contains(body, "My App") {
		t.Errorf("soft404: %d %q", resp.StatusCode, body)
	}
	if resp, _ := get("/waf/x"); resp.StatusCode != 403 {
		t.Errorf("waf: %d", resp.StatusCode)
	}
	{
		resp, err := noRedirect.Get(srv.URL + "/loginredirect/x")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 302 || resp.Header.Get("Location") != "/loginredirect/login" {
			t.Errorf("loginredirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	if resp, _ := get("/empty/x"); resp.StatusCode != 404 {
		t.Errorf("empty: %d", resp.StatusCode)
	}
	if resp, body := get("/api404/x"); resp.StatusCode != 200 || !strings.Contains(body, `"code":200`) {
		t.Errorf("api404: %d %q", resp.StatusCode, body)
	}
	for _, p := range TruePositives {
		if resp, _ := get("/real" + p); resp.StatusCode != 200 {
			t.Errorf("real%s: %d", p, resp.StatusCode)
		}
	}
	if resp, _ := get("/real/not-exist"); resp.StatusCode != 404 {
		t.Errorf("real 未列路径应 404: %d", resp.StatusCode)
	}
	if resp, _ := get("/"); resp.StatusCode != 404 {
		t.Errorf("未知场景应 404: %d", resp.StatusCode)
	}
	// fppage 受控显式头（只存在于指纹页本身；其余子路径 404，与留证里 Python 侧一致）
	resp2, body := get("/fppage/index")
	if resp2.StatusCode != 200 {
		t.Errorf("fppage/index 应 200: %d", resp2.StatusCode)
	}
	if resp2.Header.Get("Server") != "nginx" || resp2.Header.Get("X-Powered-By") != "PHP/7.4" {
		t.Errorf("fppage 受控头缺失: %v", resp2.Header)
	}
	if !strings.Contains(body, "think_exception") {
		t.Errorf("fppage body 缺技术特征: %q", body)
	}
	if resp, _ := get("/fppage/.env"); resp.StatusCode != 404 {
		t.Errorf("fppage 非指纹页应 404（paths 对拍口径）: %d", resp.StatusCode)
	}
}

// goldenDoc mock 常量存档。字段直接存原文而不是哈希：
// 漂移时 diff 能看出改了哪个字，比一对哈希值有用。
type goldenDoc struct {
	Provenance map[string]string          `json:"_provenance"`
	SPA        string                     `json:"spa"`
	Real       map[string]goldenRealEntry `json:"real"`
}

type goldenRealEntry struct {
	Ctype string `json:"ctype"`
	Body  string `json:"body"`
}

const goldenPath = "testdata/mock_constants_golden.json"

// TestMockConstantsGolden 漂移守卫：Go mock 的 SPA/REAL 常量与存档逐字节比对。
//
// 原实现用 parity.RunPy 去 import tests/mock_server.py 现场比对，但那个 Python 源文件
// 已经不在仓库里了（也违背「测试不启 Python」），实际长期处于 skip 状态。
// 现在改成冻结存档：谁顺手改了 mock 常量（会让 parity 悄悄变绿或变红），这里立刻红。
//
// 边界（如实记录）：存档是 Go 自录，不是 Python 侧真值——它挡「无声漂移」，
// 不能证明与历史 Python mock 逐字节一致。
func TestMockConstantsGolden(t *testing.T) {
	if *updateGolden {
		writeGolden(t)
		t.Logf("已重录 %s", goldenPath)
	}
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("读 mock 常量存档: %v", err)
	}
	var doc goldenDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("存档解析失败: %v", err)
	}
	if doc.Provenance["recorded"] == "" {
		t.Fatal("存档缺 _provenance.recorded：来源不明等于没存档")
	}
	if doc.SPA != SPAShell {
		t.Errorf("SPA_SHELL 漂移（存档 len=%d, 当前 len=%d）", len(doc.SPA), len(SPAShell))
	}
	if len(doc.Real) != len(Real) {
		t.Fatalf("REAL 键数漂移: 存档 %d, 当前 %d", len(doc.Real), len(Real))
	}
	for k, want := range doc.Real {
		got, ok := Real[k]
		if !ok {
			t.Errorf("当前 REAL 缺键 %q", k)
			continue
		}
		if got.Ctype != want.Ctype {
			t.Errorf("REAL[%s] ctype: 存档 %q, 当前 %q", k, want.Ctype, got.Ctype)
		}
		if got.Body != want.Body {
			t.Errorf("REAL[%s] body 漂移（存档 len=%d, 当前 len=%d）", k, len(want.Body), len(got.Body))
		}
	}
}

func writeGolden(t *testing.T) {
	t.Helper()
	doc := goldenDoc{
		Provenance: map[string]string{
			"what":     "Go mockweb 的 SPA_SHELL 与 REAL 常量存档，漂移守卫用",
			"recorded": "2026-12-04",
			"why":      "原测试用 parity.RunPy 现场 import tests/mock_server.py 比对；该 Python 源文件已不在仓库，测试长期 skip。改为冻结存档：mock 常量被无声改动时立刻红。",
			"limit":    "这是 Go 自录，不是 Python 侧真值。它挡的是『改 mock 让 parity 悄悄变绿』，不能证明与历史 Python mock 逐字节一致。",
		},
		SPA:  SPAShell,
		Real: map[string]goldenRealEntry{},
	}
	for k, v := range Real {
		doc.Real[k] = goldenRealEntry{Ctype: v.Ctype, Body: v.Body}
	}
	b, err := encodeGolden(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(goldenPath, append(b, '\n'), 0o644); err != nil {
		t.Fatalf("写存档: %v", err)
	}
}

// encodeGolden 不转义 HTML 字符：存档是给人 review 的，`<html>` 不该变成 \u003c。
func encodeGolden(doc goldenDoc) ([]byte, error) {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(buf.String(), "\n")), nil
}
