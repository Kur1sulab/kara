package bench

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// rulingFixturePackage is a small synthetic case with two raw lines and one
// contradictory claim, used to exercise the ruling queue end to end.
func rulingFixturePackage() *Package {
	raw := "8443/tcp open  https   nginx 1.24\n8443/tcp open  https-alt\n"
	return &Package{
		Version:     "bench-v3",
		GeneratedAt: "2026-12-17T10:00:00+08:00",
		Inputs: []InputFile{{
			File: "scan.txt", StoredName: "scan.txt",
			SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), Bytes: len(raw), Lines: 2, Parsed: true,
			Content: []byte(raw),
		}},
		Lines: []RawLine{
			{ID: "line-1", File: "scan.txt", Line: 1, Raw: "8443/tcp open  https   nginx 1.24", SHA: "sha-1"},
			{ID: "line-2", File: "scan.txt", Line: 2, Raw: "8443/tcp open  https-alt", SHA: "sha-2"},
		},
		Hosts: []Host{{IP: "10.0.0.1", Status: StatusObserved, SeenIn: []LineRef{{ID: "line-1", File: "scan.txt", Line: 1}}}},
		Claims: []Claim{{
			ID: "claim-0001", HostIP: "10.0.0.1", Port: 8443, Protocol: "tcp",
			Statement: "10.0.0.1:8443 服务指纹矛盾", Certainty: CertaintyConflict,
			Support: []LineRef{{ID: "line-1", File: "scan.txt", Line: 1}, {ID: "line-2", File: "scan.txt", Line: 2}},
		}},
	}
}

func TestAddRulingGeneratesStableIDAndOrdinal(t *testing.T) {
	pkg := &Package{Claims: []Claim{{ID: "claim-0001"}, {ID: "claim-0002"}}}
	add := func(r Ruling) Ruling {
		t.Helper()
		if err := AddRuling(pkg, r); err != nil {
			t.Fatal(err)
		}
		return pkg.Rulings[len(pkg.Rulings)-1]
	}

	first := add(Ruling{ClaimID: "claim-0001", Choice: "采信左", By: "审计员"})
	if first.ID != "ruling-claim-0001-1" {
		t.Fatalf("first generated ID = %q, want ruling-claim-0001-1", first.ID)
	}
	second := add(Ruling{ClaimID: "claim-0001", Choice: "存疑", By: "复核员"})
	if second.ID != "ruling-claim-0001-2" {
		t.Fatalf("second generated ID = %q, want ruling-claim-0001-2", second.ID)
	}
	other := add(Ruling{ClaimID: "claim-0002", Choice: "采信右", By: "审计员"})
	if other.ID != "ruling-claim-0002-1" {
		t.Fatalf("per-claim ordinal ID = %q, want ruling-claim-0002-1", other.ID)
	}
	explicit := add(Ruling{ID: "ruling-custom", ClaimID: "claim-0002", Choice: "存疑", By: "审计员"})
	if explicit.ID != "ruling-custom" {
		t.Fatalf("explicit ID was overwritten: %q", explicit.ID)
	}
}

func TestAddRulingRejectsDuplicateID(t *testing.T) {
	pkg := &Package{Claims: []Claim{{ID: "claim-0001"}}}
	if err := AddRuling(pkg, Ruling{ID: "ruling-fixed", ClaimID: "claim-0001", Choice: "采信左", By: "审计员"}); err != nil {
		t.Fatal(err)
	}
	err := AddRuling(pkg, Ruling{ID: "ruling-fixed", ClaimID: "claim-0001", Choice: "采信右", By: "复核员"})
	if err == nil || !strings.Contains(err.Error(), "重复") {
		t.Fatalf("duplicate ruling ID error = %v, want a duplicate-ID rejection", err)
	}
	if len(pkg.Rulings) != 1 {
		t.Fatalf("rejected ruling was appended: %+v", pkg.Rulings)
	}
}

func TestAddRulingKeepsReasonAndRawLineEvidence(t *testing.T) {
	pkg := rulingFixturePackage()
	if err := AddRuling(pkg, Ruling{
		ClaimID: "claim-0001", Choice: "采信左", By: "审计员", At: "2026-12-17T10:05:00+08:00",
		Reason:   "两份响应矛盾，左侧带完整 nginx 版本",
		Evidence: []LineRef{{ID: "line-1", File: "scan.txt", Line: 1}},
	}); err != nil {
		t.Fatal(err)
	}
	got := pkg.Rulings[0]
	if got.Reason != "两份响应矛盾，左侧带完整 nginx 版本" {
		t.Fatalf("reason lost: %q", got.Reason)
	}
	if len(got.Evidence) != 1 || got.Evidence[0].ID != "line-1" || got.Evidence[0].File != "scan.txt" || got.Evidence[0].Line != 1 {
		t.Fatalf("evidence refs lost: %+v", got.Evidence)
	}

	err := AddRuling(pkg, Ruling{
		ClaimID: "claim-0001", Choice: "采信右", By: "复核员",
		Evidence: []LineRef{{ID: "line-404", File: "scan.txt", Line: 99}},
	})
	if err == nil || !strings.Contains(err.Error(), "原始行") {
		t.Fatalf("unresolved evidence ref error = %v, want a raw-line rejection", err)
	}
	if len(pkg.Rulings) != 1 {
		t.Fatalf("ruling with unresolved evidence was appended: %+v", pkg.Rulings)
	}
}

func TestWriteCaseSealsRulingBookInManifest(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)

	manifestData, err := os.ReadFile(filepath.Join(dir, manifestName))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		SHA256Manifest map[string]string `json:"sha256_manifest"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(reportDir, "rulings.html")
	data, err := os.ReadFile(filepath.Join(dir, key))
	if err != nil {
		t.Fatalf("rulings.html missing: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("rulings.html is empty")
	}
	if manifest.SHA256Manifest[key] == "" {
		t.Fatalf("manifest missing SHA-256 entry for %s: %+v", key, manifest.SHA256Manifest)
	}
	if got := digestBytes(data); got != manifest.SHA256Manifest[key] {
		t.Fatalf("manifest hash for %s = %q, want %q", key, manifest.SHA256Manifest[key], got)
	}
	if _, err := LoadCase(dir); err != nil {
		t.Fatalf("case with sealed ruling book failed LoadCase: %v", err)
	}
}

func TestCaseIntegrityRejectsRulingBookTamper(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	if _, err := LoadCase(dir); err != nil {
		t.Fatalf("intact package: %v", err)
	}
	path := filepath.Join(dir, reportDir, "rulings.html")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("rulings.html is empty")
	}
	data[0] ^= 1
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	assertCaseIntegrityFailure(t, dir, "证据文件 SHA-256 摘要不匹配")
}

func TestRulingBookRendersSignedRulingWithRawLineEvidence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "case")
	pkg := rulingFixturePackage()
	if err := AddRuling(pkg, Ruling{
		ClaimID: "claim-0001", Choice: "采信左", By: "审计员", At: "2026-12-17T10:05:00+08:00",
		Reason:   "两份响应矛盾，左侧带完整 nginx 版本",
		Evidence: []LineRef{{ID: "line-1", File: "scan.txt", Line: 1}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := WriteCase(dir, pkg, ""); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, reportDir, "rulings.html"))
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, want := range []string{
		"ruling-claim-0001-1",
		"claim-0001",
		"采信左",
		"审计员",
		"2026-12-17T10:05:00+08:00",
		"两份响应矛盾，左侧带完整 nginx 版本",
		"scan.txt 第 1 行",
		"8443/tcp open  https   nginx 1.24",
		"10.0.0.1:8443 服务指纹矛盾",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("ruling book missing %q:\n%s", want, out)
		}
	}
	loaded, err := LoadCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Rulings) != 1 || loaded.Rulings[0].Reason == "" || len(loaded.Rulings[0].Evidence) != 1 || loaded.Rulings[0].ID != "ruling-claim-0001-1" {
		t.Fatalf("rulings did not round-trip through WriteCase/LoadCase: %+v", loaded.Rulings)
	}
}

func TestWriteCaseEmitsReadableEmptyRulingBook(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	data, err := os.ReadFile(filepath.Join(dir, reportDir, "rulings.html"))
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, want := range []string{`data-state="empty"`, "尚无", "KARA"} {
		if !strings.Contains(out, want) {
			t.Fatalf("empty ruling book missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, `data-ruling-id=`) {
		t.Fatalf("empty ruling book rendered a ruling:\n%s", out)
	}
}

func TestRulingBookMarksPendingConflicts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "case")
	pkg := rulingFixturePackage()
	if err := WriteCase(dir, pkg, ""); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, reportDir, "rulings.html"))
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	if !strings.Contains(out, "待裁定矛盾") || !strings.Contains(out, "claim-0001") {
		t.Fatalf("ruling book did not expose the unresolved conflict:\n%s", out)
	}
	if !strings.Contains(out, `data-state="conflict"`) {
		t.Fatalf("ruling book with pending conflict must render data-state=conflict:\n%s", out)
	}
	if strings.Contains(out, `data-state="empty"`) {
		t.Fatalf("pending conflict was rendered as an empty ruling book:\n%s", out)
	}
}

func TestRulingBookUsesAppleGlassTokensAndKARATextBrand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "case")
	pkg := rulingFixturePackage()
	if err := WriteCase(dir, pkg, ""); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, reportDir, "rulings.html"))
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, want := range []string{
		`data-theme="dark"`,
		`--glass-bg:#0B0D12`,
		`--glass-panel:rgba(22,25,32,.68)`,
		`--glass-panel-strong:rgba(28,32,41,.82)`,
		`--glass-panel-solid:#171B24`,
		`--glass-line:rgba(242,244,248,.14)`,
		`--glass-line-strong:rgba(242,244,248,.28)`,
		`--glass-text:#F2F4F8`,
		`--glass-muted:#A8B0BE`,
		`--glass-accent:#5AA9FF`,
		`--glass-bg:#F6F7F9`,
		`--glass-panel:rgba(255,255,255,.72)`,
		`--glass-panel-solid:#FFFFFF`,
		`--glass-text:#111827`,
		`--glass-accent:#0B5CCC`,
		`backdrop-filter:blur(20px)`,
		`border-radius:16px`,
		`class="brand-name">KARA<`,
		`id="theme-toggle"`,
		`kara-rulings-theme`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("ruling book missing Apple Glass token/contract %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{
		"wing.svg", "--wing-", ".wing", "brand-rule", "brand-word", "fringe", "--plate",
		"linear-gradient", "radial-gradient", "text-shadow", "<svg", "<img", "color-dodge", "mix-blend-mode",
	} {
		if strings.Contains(out, bad) {
			t.Fatalf("ruling book still carries superseded visual bridge %q", bad)
		}
	}
}

func TestLoadCaseAcceptsLegacyCaseWithoutRulingBookOrExtendedFields(t *testing.T) {
	for _, version := range []string{"bench-v1", "bench-v2"} {
		t.Run(version, func(t *testing.T) {
			dir := writeLegacyCaseFixture(t, version)
			if _, err := os.Stat(filepath.Join(dir, reportDir, "rulings.html")); !os.IsNotExist(err) {
				t.Fatalf("legacy fixture should not contain a ruling book: %v", err)
			}
			pkg, err := LoadCase(dir)
			if err != nil {
				t.Fatalf("legacy %s case rejected: %v", version, err)
			}
			if pkg.IntegrityState != IntegrityStateVerified {
				t.Fatalf("integrity state = %q", pkg.IntegrityState)
			}
			if version == "bench-v1" {
				if len(pkg.Rulings) != 1 || pkg.Rulings[0].Note != "旧字段" {
					t.Fatalf("legacy ruling lost: %+v", pkg.Rulings)
				}
				if pkg.Rulings[0].ID != "" || pkg.Rulings[0].Reason != "" || len(pkg.Rulings[0].Evidence) != 0 {
					t.Fatalf("legacy ruling gained invented fields: %+v", pkg.Rulings[0])
				}
			}
			if version == "bench-v2" && len(pkg.Rulings) != 0 {
				t.Fatalf("legacy v2 case without rulings decoded rulings: %+v", pkg.Rulings)
			}
		})
	}
}

func TestRulingBookRendersLegacyRulingWithoutID(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "case")
	pkg := rulingFixturePackage()
	// A bench-v1 ruling already in memory has no id/reason/evidence fields.
	pkg.Rulings = []Ruling{{ClaimID: "claim-0001", Choice: "采信左", By: "旧审计员", At: "2026-11-30T14:07:00+08:00", Note: "旧字段"}}
	if err := WriteCase(dir, pkg, ""); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, reportDir, "rulings.html"))
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, want := range []string{"旧审计员", "采信左", "2026-11-30T14:07:00+08:00", "旧版裁定", "未附原始行引用", "旧字段"} {
		if !strings.Contains(out, want) {
			t.Fatalf("legacy ruling rendering missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, `data-ruling-id=`) {
		t.Fatalf("legacy ruling without an id must not invent an anchor:\n%s", out)
	}
	loaded, err := LoadCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Rulings) != 1 || loaded.Rulings[0].ID != "" {
		t.Fatalf("legacy ruling gained an id on round-trip: %+v", loaded.Rulings)
	}
}

// writeLegacyCaseFixture writes a bench-v1/v2 case exactly as the writer did
// before the ruling queue: two sealed evidence files and no ruling book.
func writeLegacyCaseFixture(t *testing.T, version string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "legacy-case")
	for _, sub := range []string{rawDirName, evidenceDir, reportDir} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	content := "SYNTHETIC_LEGACY_RAW\n"
	if err := os.WriteFile(filepath.Join(dir, rawDirName, "scan.txt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	// Legacy decisions.json: no id, reason or evidence fields.
	decisions := []byte("[{\"claim\":\"claim-0001\",\"choice\":\"采信左\",\"by\":\"旧审计员\",\"at\":\"2026-11-30T14:07:00+08:00\",\"note\":\"旧字段\"}]\n")
	dossier := []byte("# Kara 证据册\n\n旧版案件包。\n")
	if err := os.WriteFile(filepath.Join(dir, decisionsPath), decisions, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, dossierPath), dossier, 0o644); err != nil {
		t.Fatal(err)
	}
	manifestInputs := []InputFile{{
		File: "scan.txt", StoredName: "scan.txt", Parsed: true,
		SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(content))), Bytes: len(content), Lines: 1,
	}}
	manifest := map[string]any{
		"version":      version,
		"generated_at": "2026-11-30T14:00:00+08:00",
		"inputs":       manifestInputs,
		"lines":        []RawLine{{ID: "line-1", File: "scan.txt", Line: 1, Raw: "SYNTHETIC_LEGACY_RAW", SHA: "sha-legacy"}},
		"hosts":        []Host{{IP: "10.0.0.1", Status: StatusObserved, SeenIn: []LineRef{{ID: "line-1", File: "scan.txt", Line: 1}}}},
		"claims":       []Claim{{ID: "claim-0001", HostIP: "10.0.0.1", Statement: "旧案件断言", Certainty: CertaintyConflict, Support: []LineRef{{ID: "line-1", File: "scan.txt", Line: 1}}}},
		"sha256_manifest": map[string]string{
			decisionsPath: digestBytes(decisions),
			dossierPath:   digestBytes(dossier),
		},
	}
	if version == "bench-v1" {
		manifest["rulings"] = []map[string]any{{"claim": "claim-0001", "choice": "采信左", "by": "旧审计员", "at": "2026-11-30T14:07:00+08:00", "note": "旧字段"}}
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, manifestName), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func editManifestMap(t *testing.T, dir string, edit func(map[string]any)) {
	t.Helper()
	path := filepath.Join(dir, manifestName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	edit(manifest)
	updated, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, updated, 0o644); err != nil {
		t.Fatal(err)
	}
}

func manifestSeals(t *testing.T, manifest map[string]any) map[string]any {
	t.Helper()
	seals, ok := manifest["sha256_manifest"].(map[string]any)
	if !ok {
		t.Fatalf("manifest sha256_manifest is not an object: %#v", manifest["sha256_manifest"])
	}
	return seals
}

// 新案缺 rulings.html 键（文件仍在磁盘上）必须拒绝：未封存的裁定册不可读。
func TestCaseIntegrityRejectsManifestWithoutRulingBookSeal(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	editManifestMap(t, dir, func(manifest map[string]any) {
		delete(manifestSeals(t, manifest), rulingsPath)
	})
	if _, err := os.Stat(filepath.Join(dir, reportDir, "rulings.html")); err != nil {
		t.Fatalf("probe needs the unsealed ruling book on disk: %v", err)
	}
	assertCaseIntegrityFailure(t, dir, "未封存")
}

// 旧 manifest（bench-v1/v2，无 rulings 键）若意外带未封存 rulings.html 必须失败。
func TestCaseIntegrityRejectsLegacyManifestCarryingUnsealedRulingBook(t *testing.T) {
	dir := writeLegacyCaseFixture(t, "bench-v2")
	if err := os.WriteFile(filepath.Join(dir, reportDir, "rulings.html"), []byte("<!DOCTYPE html>\n<html><body>late insert</body></html>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	assertCaseIntegrityFailure(t, dir, "未封存")
}

// manifest 封了 rulings.html 但文件被删，同样必须失败。
func TestCaseIntegrityRejectsMissingSealedRulingBook(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	if err := os.Remove(filepath.Join(dir, reportDir, "rulings.html")); err != nil {
		t.Fatal(err)
	}
	assertCaseIntegrityFailure(t, dir, "证据文件缺失")
}

func TestCaseIntegrityRejectsBlankRulingBookDigest(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	editManifestMap(t, dir, func(manifest map[string]any) {
		manifestSeals(t, manifest)[rulingsPath] = "   "
	})
	assertCaseIntegrityFailure(t, dir, "证据 SHA-256 清单缺失")
}

// 新案版本必须是 bench-v3：第一个强制封存静态裁定册的格式。
func TestNewPackageUsesBenchV3(t *testing.T) {
	if got := newPackage().Version; got != "bench-v3" {
		t.Fatalf("newPackage version = %q, want bench-v3", got)
	}
}

// 重新封存旧版本包时必须升到 bench-v3，否则新封的裁定册会被当成 legacy 包。
func TestWriteCaseStampsBenchV3OnReseal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "case")
	pkg := rulingFixturePackage()
	pkg.Version = "bench-v2"
	if err := WriteCase(dir, pkg, ""); err != nil {
		t.Fatal(err)
	}
	if pkg.Version != "bench-v3" {
		t.Fatalf("WriteCase left version %q, want bench-v3", pkg.Version)
	}
	manifestData, err := os.ReadFile(filepath.Join(dir, manifestName))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Version != "bench-v3" {
		t.Fatalf("manifest version = %q, want bench-v3", manifest.Version)
	}
	if _, err := LoadCase(dir); err != nil {
		t.Fatalf("resealed case failed LoadCase: %v", err)
	}
}

// 回归 K1-001：bench-v3 新案同时删掉 manifest 的 rulings 键与磁盘文件，不能
// 借 legacy 兼容路径通过校验（修复前 rc=0、view_state=ready）。
func TestCaseIntegrityRejectsBenchV3ManifestMissingRulingBookKeyAndFile(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	manifestData, err := os.ReadFile(filepath.Join(dir, manifestName))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Version != "bench-v3" {
		t.Fatalf("fixture manifest version = %q, want bench-v3", manifest.Version)
	}
	editManifestMap(t, dir, func(manifest map[string]any) {
		delete(manifestSeals(t, manifest), rulingsPath)
	})
	if err := os.Remove(filepath.Join(dir, reportDir, "rulings.html")); err != nil {
		t.Fatal(err)
	}
	assertCaseIntegrityFailure(t, dir, "证据 SHA-256 清单缺失")
}

// 未知/未来版本同样 fail-closed：缺 rulings 键不能降级成 legacy 包。
func TestCaseIntegrityFailsClosedForUnknownVersionWithoutRulingBookKey(t *testing.T) {
	dir := writeLegacyCaseFixture(t, "bench-v2")
	editManifestMap(t, dir, func(manifest map[string]any) {
		manifest["version"] = "bench-v4"
	})
	assertCaseIntegrityFailure(t, dir, "证据 SHA-256 清单缺失")
}

// 回归 K1-002：旧 bench-v1/v2 包没有静态裁定册时，dossier 不能指向不存在的
// report/rulings.html。
func TestDossierMarksLegacyCaseWithoutRulingBook(t *testing.T) {
	for _, version := range []string{"bench-v1", "bench-v2"} {
		t.Run(version, func(t *testing.T) {
			dir := writeLegacyCaseFixture(t, version)
			pkg, err := LoadCase(dir)
			if err != nil {
				t.Fatal(err)
			}
			md, err := RenderDossier(pkg)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(md, "report/rulings.html") {
				t.Fatalf("legacy dossier points at a ruling book that does not exist:\n%s", md)
			}
			if !strings.Contains(md, "旧版案件包无静态裁定册") {
				t.Fatalf("legacy dossier does not explain the missing ruling book:\n%s", md)
			}
		})
	}
}

// 新封存（bench-v3）包的 dossier 必须指向随包封存的裁定册。
func TestDossierPointsToRulingBookForNewSealedCase(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	pkg, err := LoadCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	md, err := RenderDossier(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md, "report/rulings.html") {
		t.Fatalf("new sealed dossier does not point at the ruling book:\n%s", md)
	}
	if strings.Contains(md, "旧版案件包无静态裁定册") {
		t.Fatalf("new sealed dossier claimed to be legacy:\n%s", md)
	}
}

// manifest 已封存裁定册的旧版本包仍应显示指针，不能误判成 legacy。
func TestDossierPointsToRulingBookWhenManifestSealedIt(t *testing.T) {
	dir := writeLegacyCaseFixture(t, "bench-v2")
	book := []byte("<!DOCTYPE html>\n<html><body>sealed book</body></html>\n")
	if err := os.WriteFile(filepath.Join(dir, reportDir, "rulings.html"), book, 0o644); err != nil {
		t.Fatal(err)
	}
	editManifestMap(t, dir, func(manifest map[string]any) {
		manifestSeals(t, manifest)[rulingsPath] = digestBytes(book)
	})
	pkg, err := LoadCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	md, err := RenderDossier(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md, "report/rulings.html") {
		t.Fatalf("dossier for a sealed ruling book does not point at it:\n%s", md)
	}
}

func TestRulingBookStateIsEmptyRuledOrConflict(t *testing.T) {
	write := func(t *testing.T, pkg *Package) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "case")
		if err := WriteCase(dir, pkg, ""); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(dir, reportDir, "rulings.html"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	quietRaw := []byte("x")
	quiet := &Package{
		Version: "bench-v2", GeneratedAt: "2026-12-17T10:00:00+08:00",
		Inputs: []InputFile{{File: "quiet.txt", StoredName: "quiet.txt", Parsed: true, SHA: fmt.Sprintf("%x", sha256.Sum256(quietRaw)), Bytes: len(quietRaw), Lines: 1, Content: quietRaw}},
	}
	empty := write(t, quiet)
	if !strings.Contains(empty, `data-state="empty"`) {
		t.Fatalf("case without rulings or conflicts must be data-state=empty:\n%s", empty)
	}
	if strings.Contains(empty, `data-state="conflict"`) || strings.Contains(empty, `data-state="ruled"`) {
		t.Fatalf("empty case claimed another state:\n%s", empty)
	}

	conflict := write(t, rulingFixturePackage())
	if !strings.Contains(conflict, `data-state="conflict"`) || strings.Contains(conflict, `data-state="empty"`) {
		t.Fatalf("pending conflict must be data-state=conflict and not empty:\n%s", conflict)
	}

	ruledPkg := rulingFixturePackage()
	if err := AddRuling(ruledPkg, Ruling{ClaimID: "claim-0001", Choice: "采信左", By: "审计员", At: "2026-12-17T10:05:00+08:00"}); err != nil {
		t.Fatal(err)
	}
	ruled := write(t, ruledPkg)
	if !strings.Contains(ruled, `data-state="ruled"`) || strings.Contains(ruled, `data-state="conflict"`) || strings.Contains(ruled, `data-state="empty"`) {
		t.Fatalf("ruled case must be data-state=ruled and nothing else:\n%s", ruled)
	}
}

func TestAddRulingNormalizesEvidenceRefs(t *testing.T) {
	pkg := rulingFixturePackage()
	if err := AddRuling(pkg, Ruling{
		ClaimID: "claim-0001", Choice: "采信左", By: "审计员",
		Evidence: []LineRef{
			{ID: "line-1"}, // file+no filled from the raw line
			{ID: "line-1", File: "scan.txt", Line: 1}, // duplicate of the previous ref
			{File: "scan.txt", Line: 2},               // id filled from file:no
		},
	}); err != nil {
		t.Fatal(err)
	}
	want := []LineRef{
		{ID: "line-1", File: "scan.txt", Line: 1},
		{ID: "line-2", File: "scan.txt", Line: 2},
	}
	if got := pkg.Rulings[0].Evidence; !reflect.DeepEqual(got, want) {
		t.Fatalf("normalized evidence = %+v, want %+v", got, want)
	}
}

func TestAddRulingRejectsInconsistentEvidenceRef(t *testing.T) {
	pkg := rulingFixturePackage()
	for _, ref := range []LineRef{
		{ID: "line-1", File: "scan.txt", Line: 7},   // line number disagrees with the raw line
		{ID: "line-1", File: "other.txt", Line: 1},  // file disagrees with the raw line
		{ID: "line-404", File: "scan.txt", Line: 1}, // id unknown while file:no resolves elsewhere
		{File: "scan.txt", Line: 9},                 // file:no that does not exist
	} {
		err := AddRuling(pkg, Ruling{ClaimID: "claim-0001", Choice: "存疑", By: "审计员", Evidence: []LineRef{ref}})
		if err == nil || !strings.Contains(err.Error(), "原始行") {
			t.Fatalf("evidence ref %+v error = %v, want a raw-line rejection", ref, err)
		}
	}
	if len(pkg.Rulings) != 0 {
		t.Fatalf("rejected evidence still appended a ruling: %+v", pkg.Rulings)
	}
}

func TestResolveEvidenceRefsResolvesIDAndFileNo(t *testing.T) {
	pkg := rulingFixturePackage()
	refs, err := ResolveEvidenceRefs(pkg, []string{"line-1", "scan.txt:2"})
	if err != nil {
		t.Fatal(err)
	}
	want := []LineRef{{ID: "line-1", File: "scan.txt", Line: 1}, {ID: "line-2", File: "scan.txt", Line: 2}}
	if !reflect.DeepEqual(refs, want) {
		t.Fatalf("resolved evidence = %+v, want %+v", refs, want)
	}
	for _, spec := range []string{"scan.txt:9", "nonsense", "", "line-404"} {
		err := func() error {
			_, err := ResolveEvidenceRefs(pkg, []string{spec})
			return err
		}()
		if err == nil {
			t.Fatalf("evidence spec %q was accepted", spec)
		}
		if spec == "scan.txt:9" && !strings.Contains(err.Error(), "原始行") {
			t.Fatalf("missing raw line error = %v, want raw-line context", err)
		}
	}
}

func TestRulingBookDoesNotLabelMismatchedRawLine(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "case")
	pkg := rulingFixturePackage()
	pkg.Rulings = []Ruling{{
		ID: "ruling-claim-0001-1", ClaimID: "claim-0001", Choice: "采信左", By: "审计员",
		At:       "2026-12-17T10:05:00+08:00",
		Evidence: []LineRef{{ID: "line-1", File: "scan.txt", Line: 7}},
	}}
	if err := WriteCase(dir, pkg, ""); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, reportDir, "rulings.html"))
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	if !strings.Contains(out, "（原始行未载入）") {
		t.Fatalf("mismatched evidence ref was not shown as unloaded:\n%s", out)
	}
	if strings.Contains(out, "8443/tcp open  https   nginx 1.24") || strings.Contains(out, "8443/tcp open  https-alt") {
		t.Fatalf("mismatched evidence ref was labelled with another raw line's text:\n%s", out)
	}
}

func TestFilterPackageCarriesRulingEvidenceLines(t *testing.T) {
	pkg := rulingFixturePackage()
	pkg.Claims[0].Support = []LineRef{{ID: "line-1", File: "scan.txt", Line: 1}}
	if err := AddRuling(pkg, Ruling{
		ClaimID: "claim-0001", Choice: "采信左", By: "审计员", At: "2026-12-17T10:05:00+08:00",
		Evidence: []LineRef{{ID: "line-2"}},
	}); err != nil {
		t.Fatal(err)
	}
	hasLine := func(p *Package, id string) bool {
		for _, line := range p.Lines {
			if line.ID == id {
				return true
			}
		}
		return false
	}

	filtered := FilterPackage(pkg, "10.0.0.1")
	if !hasLine(filtered, "line-1") || !hasLine(filtered, "line-2") {
		t.Fatalf("filter dropped a ruling evidence line: %+v", filtered.Lines)
	}
	if len(filtered.Rulings) != 1 || len(filtered.Rulings[0].Evidence) != 1 {
		t.Fatalf("filter dropped the ruling evidence refs: %+v", filtered.Rulings)
	}

	byEvidence := FilterPackage(pkg, "https-alt")
	if len(byEvidence.Claims) != 1 || byEvidence.Claims[0].ID != "claim-0001" || len(byEvidence.Rulings) != 1 {
		t.Fatalf("query on a ruling evidence line lost the claim/ruling: claims=%+v rulings=%+v", byEvidence.Claims, byEvidence.Rulings)
	}
	if !hasLine(byEvidence, "line-2") {
		t.Fatalf("query on a ruling evidence line lost the line: %+v", byEvidence.Lines)
	}
}

func TestDossierPointsToRulingBook(t *testing.T) {
	md, err := RenderDossier(rulingFixturePackage())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md, "report/rulings.html") {
		t.Fatalf("dossier does not point at the static ruling book:\n%s", md)
	}
}
