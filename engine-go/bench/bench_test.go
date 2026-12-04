package bench

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportWithProgressReportsEachInput(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.txt")
	second := filepath.Join(dir, "second.txt")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("Nmap scan report for 10.20.8.14\nHost is up\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var events []ProgressEvent
	if _, err := ImportWithProgress([]string{first, second}, func(event ProgressEvent) {
		events = append(events, event)
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("progress events = %d, want 2", len(events))
	}
	for i, event := range events {
		if event.Stage != "读取原始文件" || event.Current != i+1 || event.Total != 2 {
			t.Fatalf("event %d = %+v", i, event)
		}
	}
	if events[0].Detail != "first.txt" || events[1].Detail != "second.txt" {
		t.Fatalf("progress details = %+v", events)
	}
}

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

func TestFilterPackageKeepsRawSupportForMatchingClaim(t *testing.T) {
	pkg := &Package{
		Inputs: []InputFile{{StoredName: "scan.txt", File: "scan.txt"}},
		Lines:  []RawLine{{ID: "line-1", File: "scan.txt", Line: 3, Raw: "443/tcp open https"}},
		Claims: []Claim{{ID: "claim-1", HostIP: "10.0.0.1", Statement: "10.0.0.1:443 开放", Support: []LineRef{{ID: "line-1", File: "scan.txt", Line: 3}}}},
	}

	filtered := FilterPackage(pkg, "claim-1")
	if len(filtered.Claims) != 1 || len(filtered.Lines) != 1 || len(filtered.Inputs) != 1 {
		t.Fatalf("query dropped the claim's source closure: %+v", filtered)
	}
}

func TestRedactTextRemovesCredentialValues(t *testing.T) {
	got := RedactText("Authorization: Bearer top-secret Cookie=session-secret")
	if strings.Contains(got, "top-secret") || strings.Contains(got, "session-secret") {
		t.Fatalf("redaction leaked credential value: %q", got)
	}
	if !strings.Contains(got, "Cookie=") || !strings.Contains(got, "Authorization:") {
		t.Fatalf("redaction dropped non-secret field labels: %q", got)
	}
	got = RedactText("Authorization: Bearer plainvalue Cookie=sessionvalue")
	if strings.Contains(got, "plainvalue") || strings.Contains(got, "sessionvalue") {
		t.Fatalf("redaction leaked plain credential value: %q", got)
	}
}

func TestRenderWorkbenchRejectsUnknownSection(t *testing.T) {
	_, err := RenderWorkbench(&Package{}, ViewOptions{Section: "not-a-workspace"})
	if err == nil || !strings.Contains(err.Error(), "未知工作区") {
		t.Fatalf("unknown section error = %v", err)
	}
}

func TestRenderWorkbenchFitsNarrowTerminalAndKeepsEvidence(t *testing.T) {
	pkg := &Package{
		Inputs: []InputFile{{StoredName: "scan.txt", File: "scan.txt", Parsed: true}},
		Lines:  []RawLine{{ID: "line-1", File: "scan.txt", Line: 4, Raw: "8443/tcp open https " + strings.Repeat("very-long-service-name ", 8)}},
		Hosts:  []Host{{IP: "10.0.0.1", SeenIn: []LineRef{{ID: "line-1", File: "scan.txt", Line: 4}}}},
		Claims: []Claim{{ID: "claim-1", HostIP: "10.0.0.1", Port: 8443, Protocol: "tcp", Statement: "10.0.0.1:8443 开放，服务 https", Support: []LineRef{{ID: "line-1", File: "scan.txt", Line: 4}}, Certainty: CertaintySingle}},
	}
	view, err := RenderWorkbench(pkg, ViewOptions{Section: "claims", Width: 40})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSuffix(view, "\n"), "\n") {
		if TerminalDisplayWidth(line) > 40 {
			t.Fatalf("narrow terminal line width=%d: %q", TerminalDisplayWidth(line), line)
		}
	}
	if !strings.Contains(view, "↳") || !strings.Contains(view, "scan.txt 第 4 行") {
		t.Fatalf("narrow view lost wrapped evidence context:\n%s", view)
	}
}

func TestClipTerminalCountsCJKDisplayWidth(t *testing.T) {
	value := "案件证据工作台"
	if got := TerminalDisplayWidth(value); got != 14 {
		t.Fatalf("display width=%d, want 14", got)
	}
	clipped := ClipTerminal(value, 8)
	if TerminalDisplayWidth(clipped) > 8 || !strings.HasSuffix(clipped, "…") {
		t.Fatalf("clipped value=%q width=%d", clipped, TerminalDisplayWidth(clipped))
	}
}

func TestDossierRetainsFiveEvidenceObjects(t *testing.T) {
	pkg := &Package{
		Version: "bench-v2",
		Lines:   []RawLine{{ID: "line-1", File: "scan.txt", Line: 2, Raw: "Host is down", SHA: "sha"}},
		Hosts:   []Host{{IP: "10.0.0.9", Status: StatusUnreachable, SeenIn: []LineRef{{ID: "line-1", File: "scan.txt", Line: 2}}}},
		Claims:  []Claim{{ID: "claim-1", HostIP: "10.0.0.9", Statement: "10.0.0.9 不可达", Status: StatusUnreachable, Support: []LineRef{{ID: "line-1", File: "scan.txt", Line: 2}}, Certainty: CertaintySingle}},
		Scope:   []string{"10.0.0.0/24"},
	}
	dossier, err := BuildDossier(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(dossier.Lines) != 1 || len(dossier.Hosts) != 1 || len(dossier.Claims) != 1 {
		t.Fatalf("dossier lost evidence objects: %+v", dossier)
	}
	if len(dossier.Gaps) == 0 || dossier.Seal == "" {
		t.Fatalf("dossier missing mandatory gaps/seal: %+v", dossier)
	}
}

func TestRenderWorkbenchShowsDistinctNonSuccessStates(t *testing.T) {
	pkg := &Package{
		Inputs: []InputFile{{File: "scan.txt", StoredName: "scan.txt", Parsed: true}},
		Lines: []RawLine{
			{ID: "line-1", File: "scan.txt", Line: 1, Raw: "Host is down"},
			{ID: "line-2", File: "scan.txt", Line: 2, Raw: "443/tcp closed https"},
			{ID: "line-3", File: "scan.txt", Line: 3, Raw: "8443/tcp open https timeout"},
		},
		Claims: []Claim{
			{ID: "claim-1", HostIP: "10.0.0.1", Statement: "10.0.0.1 不可达", Status: StatusUnreachable, Support: []LineRef{{ID: "line-1", File: "scan.txt", Line: 1}}},
			{ID: "claim-2", HostIP: "10.0.0.2", Statement: "10.0.0.2:443 被拒", Status: StatusRejected, Support: []LineRef{{ID: "line-2", File: "scan.txt", Line: 2}}},
			{ID: "claim-3", HostIP: "10.0.0.3", Statement: "10.0.0.3:8443 超时", Status: StatusTimeout, Support: []LineRef{{ID: "line-3", File: "scan.txt", Line: 3}}},
			{ID: "claim-4", HostIP: "10.0.0.4", Statement: "10.0.0.4:80 未复核", Status: StatusUnreviewed, Support: []LineRef{{ID: "line-2", File: "scan.txt", Line: 2}}},
		},
	}
	view, err := RenderWorkbench(pkg, ViewOptions{Section: "claims"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{StatusUnreachable, StatusRejected, StatusTimeout, StatusUnreviewed} {
		if !strings.Contains(view, want) {
			t.Fatalf("workbench missing status %q:\n%s", want, view)
		}
	}
	// v2 keeps evidence status distinct from review and machine-certainty
	// columns, so the stable contract is the explicit [证据:状态] label.
	for _, want := range []string{"[证据:" + StatusUnreachable + "]", "[证据:" + StatusRejected + "]", "[证据:" + StatusTimeout + "]", "[证据:" + StatusUnreviewed + "]"} {
		if !strings.Contains(view, want) {
			t.Fatalf("workbench did not expose evidence status %q:\n%s", want, view)
		}
	}
}

func TestImportAnchorsHostStatusToItsOriginalLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "down.txt")
	if err := os.WriteFile(path, []byte("Nmap scan report for 10.20.8.50\nHost seems down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pkg, err := Import([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Claims) != 1 || pkg.Claims[0].Status != StatusUnreachable {
		t.Fatalf("claims = %+v, want one unreachable claim", pkg.Claims)
	}
	claim := pkg.Claims[0]
	if len(claim.Support) != 1 || claim.Support[0].Line != 2 {
		t.Fatalf("host status support = %+v, want line 2", claim.Support)
	}
	if pkg.Lines[claim.Support[0].Line-1].Raw != "Host seems down" {
		t.Fatalf("host status support did not retain raw line: %+v", pkg.Lines)
	}
}

func TestImportRendersParsedNonSuccessStatuses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "states.txt")
	text := "Nmap scan report for 10.0.0.1\nHost seems down\nNmap scan report for 10.0.0.2\n443/tcp closed https\nNmap scan report for 10.0.0.3\n8443/tcp open https timeout\nNmap scan report for 10.0.0.4\n443/tcp filtered https\n"
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	pkg, err := Import([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	view, err := RenderWorkbench(pkg, ViewOptions{Section: "claims"})
	if err != nil {
		t.Fatal(err)
	}
	// v2 keeps evidence status distinct from review and machine-certainty
	// columns, so the stable contract is the explicit [证据:状态] label.
	for _, want := range []string{"[证据:" + StatusUnreachable + "]", "[证据:" + StatusRejected + "]", "[证据:" + StatusTimeout + "]", "[证据:" + StatusUnreviewed + "]"} {
		if !strings.Contains(view, want) {
			t.Fatalf("parsed workbench missing status %q:\n%s", want, view)
		}
	}
}
