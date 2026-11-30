package cli

import (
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
