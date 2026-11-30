package bench

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportNmapPreservesLinesAndBuildsClaims(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "scan-a.txt")
	second := filepath.Join(dir, "scan-b.txt")
	if err := os.WriteFile(first, []byte("Nmap scan report for app (10.20.8.14)\nHost is up\nPORT     STATE SERVICE VERSION\n8443/tcp open  https   nginx 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("Nmap scan report for 10.20.8.14\nHost is up\n8443/tcp open  https-alt\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pkg, err := Import([]string{first, second})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Lines) != 7 {
		t.Fatalf("raw line count = %d, want 7", len(pkg.Lines))
	}
	if len(pkg.Inputs) != 2 || pkg.Inputs[0].Lines != 4 || pkg.Inputs[1].Lines != 3 {
		t.Fatalf("input line counts = %+v, want 4 and 3", pkg.Inputs)
	}
	if pkg.Lines[3].Raw != "8443/tcp open  https   nginx 1.24" {
		t.Fatalf("raw line changed: %q", pkg.Lines[3].Raw)
	}
	if len(pkg.Hosts) != 1 || pkg.Hosts[0].IP != "10.20.8.14" {
		t.Fatalf("hosts = %+v", pkg.Hosts)
	}
	if len(pkg.Hosts[0].Names) != 1 || pkg.Hosts[0].Names[0] != "app" {
		t.Fatalf("host names = %+v", pkg.Hosts[0].Names)
	}
	if len(pkg.Claims) != 1 {
		t.Fatalf("claims = %d, want one endpoint claim", len(pkg.Claims))
	}
	claim := pkg.Claims[0]
	if claim.Certainty != CertaintyConflict {
		t.Fatalf("certainty = %q, want %q", claim.Certainty, CertaintyConflict)
	}
	if len(claim.Support) != 2 || claim.Support[0].File == "" || claim.Support[0].Line == 0 {
		t.Fatalf("support = %+v", claim.Support)
	}
	if !strings.Contains(claim.Statement, "10.20.8.14:8443") {
		t.Fatalf("statement = %q", claim.Statement)
	}
}

func TestImportNmapAcceptsCommentedReportHeader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "standard-nmap.txt")
	text := "# Nmap 7.94 scan report for 10.20.8.14\nHost is up.\nPORT     STATE SERVICE\n8443/tcp open  https\n"
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}

	pkg, err := Import([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Hosts) != 1 || pkg.Hosts[0].IP != "10.20.8.14" {
		t.Fatalf("hosts = %+v", pkg.Hosts)
	}
	if len(pkg.Claims) != 1 || pkg.Claims[0].HostIP != "10.20.8.14" || pkg.Claims[0].Port != 8443 {
		t.Fatalf("claims = %+v", pkg.Claims)
	}
}

func TestRenderDossierLinksEveryClaimToRawLines(t *testing.T) {
	pkg := &Package{
		Lines:  []RawLine{{ID: "line-1", File: "scan.txt", Line: 4, Raw: "443/tcp open https", SHA: "abc"}},
		Hosts:  []Host{{IP: "10.0.0.1", SeenIn: []LineRef{{ID: "line-1", File: "scan.txt", Line: 4}}}},
		Claims: []Claim{{ID: "claim-1", HostIP: "10.0.0.1", Port: 443, Protocol: "tcp", Statement: "10.0.0.1:443 开放，服务 https", Support: []LineRef{{ID: "line-1", File: "scan.txt", Line: 4}}, Certainty: CertaintySingle}},
	}
	md, err := RenderDossier(pkg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"证据册", "claim-1", "scan.txt 第 4 行", "443/tcp open https", "封印"} {
		if !strings.Contains(md, want) {
			t.Fatalf("dossier missing %q:\n%s", want, md)
		}
	}
	if pkg.Seal == "" {
		t.Fatal("seal was not recorded")
	}
}

func TestAddRulingRequiresSignedHumanDecision(t *testing.T) {
	pkg := &Package{Claims: []Claim{{ID: "claim-1", Certainty: CertaintyConflict}}}
	if err := AddRuling(pkg, Ruling{ClaimID: "claim-1", Choice: "采信左", By: "审计员", At: "2026-11-30T14:07:00+08:00"}); err != nil {
		t.Fatal(err)
	}
	if len(pkg.Rulings) != 1 || pkg.Rulings[0].By != "审计员" {
		t.Fatalf("rulings = %+v", pkg.Rulings)
	}
	if err := AddRuling(pkg, Ruling{ClaimID: "claim-1", Choice: "采信左"}); err == nil {
		t.Fatal("unsigned ruling unexpectedly accepted")
	}
}

func TestImportDisambiguatesDuplicateBasenames(t *testing.T) {
	dir := t.TempDir()
	leftDir := filepath.Join(dir, "left")
	rightDir := filepath.Join(dir, "right")
	if err := os.MkdirAll(leftDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rightDir, 0o755); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(leftDir, "scan.txt")
	right := filepath.Join(rightDir, "scan.txt")
	for _, item := range []struct {
		path string
		text string
	}{
		{left, "Nmap scan report for 10.0.0.1\n80/tcp open http\n"},
		{right, "Nmap scan report for 10.0.0.2\n443/tcp open https\n"},
	} {
		if err := os.WriteFile(item.path, []byte(item.text), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	pkg, err := Import([]string{left, right})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Inputs) != 2 || pkg.Inputs[0].StoredName == pkg.Inputs[1].StoredName {
		t.Fatalf("stored names are not unique: %+v", pkg.Inputs)
	}
	if len(pkg.Lines) != 4 || pkg.Lines[0].File == pkg.Lines[2].File {
		t.Fatalf("raw source labels are ambiguous: %+v", pkg.Lines)
	}
	if pkg.Lines[0].File != pkg.Inputs[0].StoredName || pkg.Lines[2].File != pkg.Inputs[1].StoredName {
		t.Fatalf("raw source labels do not follow archive names: %+v", pkg.Lines)
	}
}
