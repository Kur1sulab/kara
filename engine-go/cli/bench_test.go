package cli

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kur1sulab/kara/engine-go/bench"
)

func TestBenchCLIImportsAndExportsDossier(t *testing.T) {
	resetProgress(t)
	dir := t.TempDir()
	input := filepath.Join(dir, "scan.txt")
	if err := os.WriteFile(input, []byte("Nmap scan report for app (10.20.8.14)\nHost is up\nPORT     STATE SERVICE\n8443/tcp open  https\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	caseDir := filepath.Join(dir, "case")
	export := filepath.Join(dir, "deliverable.md")
	t.Chdir(dir)
	if code := Run([]string{"bench", "--inbox", input, "--case", caseDir, "--section", "claims", "--export", export}); code != 0 {
		t.Fatalf("bench exit=%d", code)
	}
	data, err := os.ReadFile(export)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"10.20.8.14:8443", "scan.txt 第 4 行", "8443/tcp open  https", "封印"} {
		if !strings.Contains(text, want) {
			t.Fatalf("export missing %q:\n%s", want, text)
		}
	}
	if _, err := os.Stat(filepath.Join(caseDir, "raw", "scan.txt")); err != nil {
		t.Fatalf("raw archive missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(caseDir, "manifest.json")); err != nil {
		t.Fatalf("manifest missing: %v", err)
	}
}

func TestBenchCLIShowsEvidenceWorkbenchNavigation(t *testing.T) {
	resetProgress(t)
	dir := t.TempDir()
	input := filepath.Join(dir, "scan.txt")
	if err := os.WriteFile(input, []byte("Nmap scan report for 10.20.8.14\nHost is up\n8443/tcp open https\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	caseDir := filepath.Join(dir, "case")
	t.Chdir(dir)
	var output strings.Builder
	oldStdout := os.Stdout
	readPipe, writePipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writePipe
	code := Run([]string{"bench", "--inbox", input, "--case", caseDir, "--section", "claims"})
	if err := writePipe.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = oldStdout
	if _, err := io.Copy(&output, readPipe); err != nil {
		t.Fatal(err)
	}
	if err := readPipe.Close(); err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("bench exit=%d", code)
	}
	text := output.String()
	for _, want := range []string{"Kara / 案件包证据工作台", "收件箱", "资产图", "证据队列", "交付包", "scan.txt 第 3 行"} {
		if !strings.Contains(text, want) {
			t.Fatalf("workbench output missing %q:\n%s", want, text)
		}
	}
	for _, forbidden := range []string{"state=unknown", "confirmed", "records:"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("workbench output leaked machine label %q:\n%s", forbidden, text)
		}
	}
}

func TestBenchCLIJSONIsPureAndRedacted(t *testing.T) {
	resetProgress(t)
	dir := t.TempDir()
	input := filepath.Join(dir, "scan.txt")
	if err := os.WriteFile(input, []byte("Nmap scan report for 10.20.8.14\n8443/tcp open https Authorization: Bearer topsecret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	caseDir := filepath.Join(dir, "case")
	t.Chdir(dir)
	t.Setenv("KARA_COOKIE", "session-topsecret")
	var output strings.Builder
	oldStdout := os.Stdout
	readPipe, writePipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writePipe
	code := Run([]string{"bench", "--inbox", input, "--case", caseDir, "--section", "claims", "--format", "json"})
	if err := writePipe.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = oldStdout
	if _, err := io.Copy(&output, readPipe); err != nil {
		t.Fatal(err)
	}
	if err := readPipe.Close(); err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("bench json exit=%d", code)
	}
	var document map[string]any
	if err := json.Unmarshal([]byte(output.String()), &document); err != nil {
		t.Fatalf("machine output is not one JSON document: %v\n%s", err, output.String())
	}
	if document["format"] != "json" || document["entrypoint"] == nil {
		t.Fatalf("machine contract missing format/entrypoint: %#v", document)
	}
	if document["view_state"] != "ready" && document["view_state"] != "degraded" {
		t.Fatalf("unexpected view state: %#v", document["view_state"])
	}
	for _, forbidden := range []string{"Kara /", "topsecret", "session-topsecret", "[+]"} {
		if strings.Contains(output.String(), forbidden) {
			t.Fatalf("machine output leaked %q:\n%s", forbidden, output.String())
		}
	}
}

func TestBenchCLIJSONRejectsUnknownSection(t *testing.T) {
	resetProgress(t)
	dir := t.TempDir()
	input := filepath.Join(dir, "scan.txt")
	if err := os.WriteFile(input, []byte("Nmap scan report for 10.20.8.14\n8443/tcp open https\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	caseDir := filepath.Join(dir, "case")
	t.Chdir(dir)
	code, output := captureRun(t, "bench", "--inbox", input, "--case", caseDir, "--section", "not-a-workspace", "--format", "json")
	if code != 2 {
		t.Fatalf("invalid machine section exit=%d, output=%s", code, output)
	}
	var document map[string]any
	if err := json.Unmarshal([]byte(output), &document); err != nil {
		t.Fatalf("machine error is not one JSON document: %v\n%s", err, output)
	}
	if document["view_state"] != "error" || document["stage"] != "render" {
		t.Fatalf("unexpected machine error document: %#v", document)
	}
	if !strings.Contains(document["error"].(string), "未知工作区") {
		t.Fatalf("machine error lost section context: %#v", document)
	}
}

func TestBenchCLIReadsVerifiedCaseWithoutRewritingIt(t *testing.T) {
	resetProgress(t)
	dir := t.TempDir()
	input := filepath.Join(dir, "scan.txt")
	caseDir := filepath.Join(dir, "case")
	if err := os.WriteFile(input, []byte("Nmap scan report for 192.0.2.1\nHost is up\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, output := captureRun(t, "bench", "--inbox", input, "--case", caseDir); code != 0 {
		t.Fatalf("import exit=%d: %s", code, output)
	}
	path := filepath.Join(caseDir, "report", "evidence.md")
	readReport := func() string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	original := readReport()
	if code, output := captureRun(t, "bench", "--case", caseDir); code != 0 || !strings.Contains(output, "完整性状态：已校验") {
		t.Fatalf("verified read exit=%d: %s", code, output)
	}
	if readReport() != original {
		t.Fatal("reading a case rewrote its archived report")
	}
	if err := os.WriteFile(path, []byte("tampered report\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, output := captureRun(t, "bench", "--case", caseDir, "--format", "json"); code != 1 || !strings.Contains(output, "证据文件 SHA-256 摘要不匹配") {
		t.Fatalf("tampered read exit=%d: %s", code, output)
	}
}

func TestBenchCLIRecordsSignedRuling(t *testing.T) {
	resetProgress(t)
	dir := t.TempDir()
	input := filepath.Join(dir, "scan.txt")
	content := "Nmap scan report for 10.0.0.1\nHost is up\n80/tcp open http\n"
	if err := os.WriteFile(input, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	caseDir := filepath.Join(dir, "case")
	t.Chdir(dir)
	if code := Run([]string{"bench", "--inbox", input, "--case", caseDir, "--section", "claims"}); code != 0 {
		t.Fatalf("initial bench exit=%d", code)
	}
	if code := Run([]string{"bench", "--case", caseDir, "--claim", "claim-0001", "--choice", "存疑", "--by", "审计员", "--at", "2026-11-30T14:07:00+08:00", "--section", "dossier"}); code != 0 {
		t.Fatalf("ruling bench exit=%d", code)
	}
	dossier, err := os.ReadFile(filepath.Join(caseDir, "report", "evidence.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"人工裁定", "审计员", "存疑", "2026-11-30T14:07:00+08:00"} {
		if !strings.Contains(string(dossier), want) {
			t.Fatalf("dossier missing ruling %q:\n%s", want, dossier)
		}
	}
}

func writeBenchRulingCase(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	input := filepath.Join(dir, "scan.txt")
	content := "Nmap scan report for 10.0.0.1\nHost is up\n80/tcp open http\n"
	if err := os.WriteFile(input, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	caseDir := filepath.Join(dir, "case")
	t.Chdir(dir)
	if code := Run([]string{"bench", "--inbox", input, "--case", caseDir, "--section", "claims"}); code != 0 {
		t.Fatalf("initial bench exit=%d", code)
	}
	return caseDir
}

func TestBenchCLIRecordsRulingIDReasonEvidenceAndPointsAtBook(t *testing.T) {
	resetProgress(t)
	caseDir := writeBenchRulingCase(t)
	code, output := captureRun(t, "bench", "--case", caseDir,
		"--claim", "claim-0001", "--choice", "存疑", "--by", "审计员",
		"--id", "ruling-fixed-1", "--reason", "响应矛盾，需要人工复核",
		"--evidence", "scan.txt:3", "--evidence", "line-0003",
		"--at", "2026-12-17T11:00:00+08:00", "--section", "claims")
	if code != 0 {
		t.Fatalf("ruling bench exit=%d: %s", code, output)
	}
	if !strings.Contains(output, filepath.Join("report", "rulings.html")) {
		t.Fatalf("text output does not point at the ruling book:\n%s", output)
	}
	if !strings.Contains(output, "ruling-fixed-1") {
		t.Fatalf("text output does not show the ruling id:\n%s", output)
	}

	decisions, err := os.ReadFile(filepath.Join(caseDir, "evidence", "decisions.json"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(decisions)
	for _, want := range []string{
		`"id": "ruling-fixed-1"`,
		`"claim": "claim-0001"`,
		`"reason": "响应矛盾，需要人工复核"`,
		`"file": "scan.txt"`,
		`"no": 3`,
		`"id": "line-0003"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("decisions.json missing %q:\n%s", want, text)
		}
	}
	if got := strings.Count(text, `"no": 3`); got != 1 {
		t.Fatalf("duplicate evidence specs were not deduped (%d refs):\n%s", got, text)
	}

	book, err := os.ReadFile(filepath.Join(caseDir, "report", "rulings.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ruling-fixed-1", "响应矛盾，需要人工复核", "scan.txt 第 3 行", "80/tcp open http"} {
		if !strings.Contains(string(book), want) {
			t.Fatalf("rulings.html missing %q:\n%s", want, book)
		}
	}
}

func TestBenchCLIJSONExposesRulingIDReasonEvidence(t *testing.T) {
	resetProgress(t)
	caseDir := writeBenchRulingCase(t)
	code, output := captureRun(t, "bench", "--case", caseDir,
		"--claim", "claim-0001", "--choice", "存疑", "--by", "审计员",
		"--reason", "响应矛盾，需要人工复核", "--evidence", "scan.txt:3",
		"--at", "2026-12-17T11:00:00+08:00", "--section", "claims", "--format", "json")
	if code != 0 {
		t.Fatalf("ruling bench json exit=%d: %s", code, output)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(output), &doc); err != nil {
		t.Fatalf("machine output is not one JSON document: %v\n%s", err, output)
	}
	rulingsPath, _ := doc["rulings_path"].(string)
	if !strings.Contains(rulingsPath, filepath.Join("report", "rulings.html")) {
		t.Fatalf("machine output does not expose the ruling book path: %#v", doc["rulings_path"])
	}
	claims, _ := doc["claims"].([]any)
	if len(claims) == 0 {
		t.Fatalf("machine output has no claims: %s", output)
	}
	claim, _ := claims[0].(map[string]any)
	rulings, _ := claim["rulings"].([]any)
	if len(rulings) != 1 {
		t.Fatalf("machine output rulings = %#v", claim["rulings"])
	}
	ruling, _ := rulings[0].(map[string]any)
	if ruling["id"] != "ruling-claim-0001-1" {
		t.Fatalf("machine ruling id = %#v", ruling["id"])
	}
	if ruling["reason"] != "响应矛盾，需要人工复核" {
		t.Fatalf("machine ruling reason = %#v", ruling["reason"])
	}
	refs, _ := ruling["evidence"].([]any)
	if len(refs) != 1 {
		t.Fatalf("machine ruling evidence = %#v", ruling["evidence"])
	}
	ref, _ := refs[0].(map[string]any)
	if ref["file"] != "scan.txt" || ref["no"] != float64(3) || ref["line"] != float64(3) {
		t.Fatalf("machine ruling evidence ref = %#v", ref)
	}
	if ref["available"] != true {
		t.Fatalf("machine ruling evidence ref is not marked available: %#v", ref)
	}
	if raw, _ := ref["raw"].(string); !strings.Contains(raw, "80/tcp open http") {
		t.Fatalf("machine ruling evidence ref lost the raw line: %#v", ref)
	}
}

func TestBenchCLIRejectsUnresolvableEvidenceSpec(t *testing.T) {
	resetProgress(t)
	caseDir := writeBenchRulingCase(t)
	code, output := captureRun(t, "bench", "--case", caseDir,
		"--claim", "claim-0001", "--choice", "存疑", "--by", "审计员",
		"--evidence", "scan.txt:99", "--format", "json")
	if code != 2 || !strings.Contains(output, "证据引用的原始行不存在") {
		t.Fatalf("unresolvable evidence exit=%d: %s", code, output)
	}
	code, output = captureRun(t, "bench", "--case", caseDir,
		"--claim", "claim-0001", "--choice", "存疑", "--by", "审计员",
		"--evidence", "not-a-ref", "--format", "json")
	if code != 2 || !strings.Contains(output, "无效的证据引用") {
		t.Fatalf("malformed evidence exit=%d: %s", code, output)
	}
}

func TestBenchMachineDocumentOnlyAdvertisesExistingRulingBook(t *testing.T) {
	dir := t.TempDir()
	pkg := &bench.Package{
		Version: "bench-v1",
		Inputs:  []bench.InputFile{{File: "scan.txt", StoredName: "scan.txt", SHA: strings.Repeat("a", 64), Bytes: 1, Lines: 1}},
	}
	doc := buildBenchMachineDocument(pkg, pkg, bench.ViewOptions{Section: "claims"}, dir, "")
	if doc.RulingsPath != "" {
		t.Fatalf("legacy case without a ruling book advertised %q", doc.RulingsPath)
	}
	bookDir := filepath.Join(dir, "report")
	if err := os.MkdirAll(bookDir, 0o755); err != nil {
		t.Fatal(err)
	}
	book := filepath.Join(bookDir, "rulings.html")
	if err := os.WriteFile(book, []byte("<html></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	doc = buildBenchMachineDocument(pkg, pkg, bench.ViewOptions{Section: "claims"}, dir, "")
	if !strings.Contains(doc.RulingsPath, filepath.Join("report", "rulings.html")) {
		t.Fatalf("existing ruling book not advertised: %q", doc.RulingsPath)
	}
}

// 回归 K1-001：新案删掉 manifest 的 rulings 键与磁盘裁定册后，CLI 必须报错
// （exit=1、view_state=error），不能 rc=0、view_state=ready 降级通过。
func TestBenchCLIRejectsDowngradedRulingBookManifest(t *testing.T) {
	resetProgress(t)
	caseDir := writeBenchRulingCase(t)
	manifestPath := filepath.Join(caseDir, "manifest.json")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	seals, ok := manifest["sha256_manifest"].(map[string]any)
	if !ok {
		t.Fatalf("manifest sha256_manifest is not an object: %#v", manifest["sha256_manifest"])
	}
	delete(seals, filepath.Join("report", "rulings.html"))
	updated, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, updated, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(caseDir, "report", "rulings.html")); err != nil {
		t.Fatal(err)
	}
	code, output := captureRun(t, "bench", "--case", caseDir, "--format", "json")
	if code != 1 {
		t.Fatalf("downgraded manifest exit=%d, want 1: %s", code, output)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(output), &doc); err != nil {
		t.Fatalf("error output is not one JSON document: %v\n%s", err, output)
	}
	if doc["view_state"] != "error" {
		t.Fatalf("downgraded manifest view_state=%#v, want error", doc["view_state"])
	}
	if stage, _ := doc["stage"].(string); stage != "load" {
		t.Fatalf("downgraded manifest stage=%q, want load", stage)
	}
	if msg, _ := doc["error"].(string); !strings.Contains(msg, "案件包完整性校验失败") {
		t.Fatalf("downgraded manifest error=%q", msg)
	}
}
