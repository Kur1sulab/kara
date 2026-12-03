package cli

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
