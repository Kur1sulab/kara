package bench

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const syntheticRaw = "SYNTHETIC_RAW_MARKER\r\nlast byte\n"

func TestCaseIntegrityRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stored string
		raw    string
	}{
		{"exact bytes", "扫描 1.txt", syntheticRaw + "\x00\xff"},
		{"zero bytes", "empty.txt", ""},
		// The bench-v1 writer stored an empty StoredName as raw/input.txt.
		{"legacy default", "", syntheticRaw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, pkg := writeIntegrityFixture(t, tc.stored, tc.raw)
			got, err := LoadCase(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Inputs) != 1 || !bytes.Equal(got.Inputs[0].Content, []byte(tc.raw)) {
				t.Fatal("round trip did not preserve the complete raw bytes")
			}
			if got.Inputs[0].StoredName != tc.stored || got.Inputs[0].SHA != pkg.Inputs[0].SHA || got.Inputs[0].Bytes != len(tc.raw) {
				t.Fatal("round trip changed manifest metadata")
			}
		})
	}
}

func TestCaseIntegrityWritesEvidenceManifestAndState(t *testing.T) {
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
	for _, name := range []string{
		filepath.Join(evidenceDir, "decisions.json"),
		filepath.Join(reportDir, "evidence.md"),
	} {
		if manifest.SHA256Manifest[name] == "" {
			t.Fatalf("manifest missing SHA-256 entry for %s: %+v", name, manifest.SHA256Manifest)
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if len(data) == 0 {
			t.Fatalf("fixture evidence file %s is empty", name)
		}
		if got := digestBytes(data); got != manifest.SHA256Manifest[name] {
			t.Fatalf("manifest hash for %s = %q, want %q", name, manifest.SHA256Manifest[name], got)
		}
	}

	pkg, err := LoadCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if pkg.IntegrityState != IntegrityStateVerified {
		t.Fatalf("integrity state = %q, want %q", pkg.IntegrityState, IntegrityStateVerified)
	}
	md, err := RenderDossier(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md, "sha256-manifest") || !strings.Contains(md, IntegrityStateVerified) {
		t.Fatalf("rendered dossier did not expose integrity state:\n%s", md)
	}
}

func TestCaseIntegrityRejectsRawChanges(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(string, string) error
		want string
	}{
		{"one byte changed", func(path, raw string) error {
			data := []byte(raw)
			data[len(data)-1] ^= 1
			return os.WriteFile(path, data, 0o644)
		}, "SHA-256 摘要不匹配"},
		{"truncated", func(path, raw string) error {
			return os.Truncate(path, int64(len(raw)-1))
		}, "字节数不匹配"},
		{"appended", func(path, raw string) error {
			return os.WriteFile(path, []byte(raw+"\n"), 0o644)
		}, "字节数不匹配"},
		{"missing", func(path, _ string) error {
			return os.Remove(path)
		}, "归档原始文件缺失"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, rawPath, _ := writeIntegrityFixture(t, "SYNTHETIC_NAME_MARKER.txt", syntheticRaw)
			if _, err := LoadCase(dir); err != nil {
				t.Fatalf("intact package: %v", err)
			}
			if err := tc.edit(rawPath, syntheticRaw); err != nil {
				t.Fatal(err)
			}
			assertCaseIntegrityFailure(t, dir, tc.want)
		})
	}
}

func TestCaseIntegrityRejectsEvidenceChanges(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{"decisions", filepath.Join(evidenceDir, "decisions.json")},
		{"dossier", filepath.Join(reportDir, "evidence.md")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
			if _, err := LoadCase(dir); err != nil {
				t.Fatalf("intact package: %v", err)
			}
			path := filepath.Join(dir, tc.path)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(data) == 0 {
				t.Fatalf("fixture evidence file %s is empty", tc.path)
			}
			data[0] ^= 1
			if err := os.WriteFile(path, data, 0o644); err != nil {
				t.Fatal(err)
			}
			assertCaseIntegrityFailure(t, dir, "证据文件 SHA-256 摘要不匹配")
		})
	}
}

func TestCaseIntegrityExportKeepsDossierSealConsistent(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	pkg, err := LoadCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	path, err := ExportDossier(dir, pkg)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Seal == "" || !strings.Contains(string(data), "`"+loaded.Seal+"`") {
		t.Fatal("verified manifest seal disagrees with the exported dossier")
	}
}

func TestCaseIntegrityExportRejectsTamperedEvidence(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	pkg, err := LoadCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	dossier := filepath.Join(reportDir, "evidence.md")
	manifest, report := read(manifestName), read(dossier)
	if err := os.WriteFile(filepath.Join(dir, evidenceDir, "decisions.json"), []byte("[]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportDossier(dir, pkg); err == nil || !strings.Contains(err.Error(), "证据文件 SHA-256 摘要不匹配") {
		t.Fatalf("export must reject the tampered case, got %v", err)
	}
	if !bytes.Equal(manifest, read(manifestName)) || !bytes.Equal(report, read(dossier)) {
		t.Fatal("failed export rewrote the case manifest or report")
	}
	assertCaseIntegrityFailure(t, dir, "证据文件 SHA-256 摘要不匹配")
}

func TestCaseIntegrityRejectsInvalidManifest(t *testing.T) {
	for _, manifest := range []string{"null", `{"version":"bench-v1"}`, "SYNTHETIC_RAW_MARKER"} {
		dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
		assertCaseIntegrityFailure(t, dir, "案件 manifest 格式无效")
	}
}

func TestCaseIntegrityRejectsManifestLink(t *testing.T) {
	dir, _, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	path := filepath.Join(dir, "manifest.json")
	other := filepath.Join(dir, "synthetic-copy.json")
	if err := os.Rename(path, other); err != nil {
		t.Fatal(err)
	}
	symlinkIntegrityFixture(t, other, path)
	assertCaseIntegrityFailure(t, dir, "案件 manifest 类型异常")
}

func TestCaseIntegrityRejectsInvalidManifestInputs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field string
		value string // empty means omit the field entirely
		want  string
	}{
		{"missing byte count on empty file", "bytes", "", "完整性元数据缺失"},
		{"null byte count on empty file", "bytes", "null", "完整性元数据缺失"},
		{"negative byte count", "bytes", "-1", "完整性元数据无效"},
		{"missing hash", "sha", "", "完整性元数据缺失"},
		{"invalid hash", "sha", `"` + strings.Repeat("x", 64) + `"`, "完整性元数据无效"},
		{"short hash", "sha", `"abc"`, "完整性元数据无效"},
		{"subdirectory", "stored_name", `"nested/SYNTHETIC_NAME_MARKER.txt"`, "StoredName 异常"},
		{"parent name", "stored_name", `".."`, "StoredName 异常"},
		{"windows separator", "stored_name", `"nested\\SYNTHETIC_NAME_MARKER.txt"`, "StoredName 异常"},
		{"control in name", "stored_name", `"SYNTHETIC_NAME_MARKER\u0000.txt"`, "StoredName 异常"},
		{"blank name", "stored_name", `" "`, "StoredName 异常"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, _ := writeIntegrityFixture(t, "SYNTHETIC_NAME_MARKER.txt", "")
			editIntegrityManifest(t, dir, func(inputs []map[string]json.RawMessage) []map[string]json.RawMessage {
				if tc.value == "" {
					delete(inputs[0], tc.field)
				} else {
					inputs[0][tc.field] = json.RawMessage(tc.value)
				}
				return inputs
			})
			assertCaseIntegrityFailure(t, dir, tc.want)
		})
	}
}

func TestCaseIntegrityRejectsDuplicateStoredNames(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy-default=%t", legacy), func(t *testing.T) {
			dir, _, _ := writeIntegrityFixture(t, "input.txt", syntheticRaw)
			editIntegrityManifest(t, dir, func(inputs []map[string]json.RawMessage) []map[string]json.RawMessage {
				second := make(map[string]json.RawMessage)
				for key, value := range inputs[0] {
					second[key] = value
				}
				if legacy {
					delete(second, "stored_name")
				}
				return append(inputs, second)
			})
			assertCaseIntegrityFailure(t, dir, "StoredName 重复")
		})
	}
}

func TestCaseIntegrityChecksEveryInput(t *testing.T) {
	dir, _, pkg := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	second := pkg.Inputs[0]
	second.StoredName = "scan-2.txt" // Import disambiguates a shared source basename this way.
	pkg.Inputs = append(pkg.Inputs, second)
	if err := WriteCase(dir, pkg, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadCase(dir); err != nil || len(got.Inputs) != 2 {
		t.Fatalf("distinct raw files with the same content should open: %v", err)
	}
	if err := os.Truncate(filepath.Join(dir, "raw", second.StoredName), 0); err != nil {
		t.Fatal(err)
	}
	assertCaseIntegrityFailure(t, dir, "输入 #2：归档原始文件字节数不匹配")
}

func TestCaseIntegrityRejectsNonRegularRawEntries(t *testing.T) {
	t.Run("file link", func(t *testing.T) {
		dir, rawPath, _ := writeIntegrityFixture(t, "SYNTHETIC_NAME_MARKER.txt", syntheticRaw)
		other := filepath.Join(dir, "synthetic-copy.txt")
		if err := os.Rename(rawPath, other); err != nil {
			t.Fatal(err)
		}
		symlinkIntegrityFixture(t, other, rawPath)
		assertCaseIntegrityFailure(t, dir, "归档原始文件类型异常")
	})
	t.Run("directory link", func(t *testing.T) {
		dir, rawPath, _ := writeIntegrityFixture(t, "SYNTHETIC_NAME_MARKER.txt", syntheticRaw)
		rawDir := filepath.Dir(rawPath)
		other := filepath.Join(dir, "synthetic-copy")
		if err := os.Rename(rawDir, other); err != nil {
			t.Fatal(err)
		}
		symlinkIntegrityFixture(t, other, rawDir)
		assertCaseIntegrityFailure(t, dir, "归档目录类型异常")
	})
}

func TestCaseIntegrityRejectsAliasedRawEntries(t *testing.T) {
	dir, rawPath, _ := writeIntegrityFixture(t, "scan.txt", syntheticRaw)
	if err := os.Link(rawPath, filepath.Join(dir, "raw", "scan-alias.txt")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	editIntegrityManifest(t, dir, func(inputs []map[string]json.RawMessage) []map[string]json.RawMessage {
		return append(inputs, map[string]json.RawMessage{
			"stored_name": json.RawMessage(`"scan-alias.txt"`),
			"sha":         inputs[0]["sha"],
			"bytes":       inputs[0]["bytes"],
		})
	})
	assertCaseIntegrityFailure(t, dir, "StoredName 指向同一归档文件")
}

func writeIntegrityFixture(t *testing.T, storedName, content string) (string, string, *Package) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "case")
	pkg := &Package{Version: "bench-v1", Inputs: []InputFile{{
		File: "SYNTHETIC_NAME_MARKER.txt", SourcePath: "SYNTHETIC_PATH_MARKER", StoredName: storedName,
		SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(content))), Bytes: len(content), Content: []byte(content),
	}}}
	if err := WriteCase(dir, pkg, ""); err != nil {
		t.Fatal(err)
	}
	if storedName == "" {
		storedName = "input.txt"
	}
	return dir, filepath.Join(dir, "raw", storedName), pkg
}

func editIntegrityManifest(t *testing.T, dir string, edit func([]map[string]json.RawMessage) []map[string]json.RawMessage) {
	t.Helper()
	path := filepath.Join(dir, "manifest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]json.RawMessage
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	var inputs []map[string]json.RawMessage
	if err := json.Unmarshal(manifest["inputs"], &inputs); err != nil {
		t.Fatal(err)
	}
	updated, err := json.Marshal(edit(inputs))
	if err != nil {
		t.Fatal(err)
	}
	manifest["inputs"] = updated
	data, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func symlinkIntegrityFixture(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

func assertCaseIntegrityFailure(t *testing.T, dir, reason string) {
	t.Helper()
	got, err := LoadCase(dir)
	if err == nil || got != nil {
		t.Fatalf("LoadCase accepted invalid input or returned a partial package (want %q)", reason)
	}
	message := err.Error()
	if !strings.Contains(message, "案件包完整性校验失败") || !strings.Contains(message, reason) {
		t.Fatalf("error = %q, want integrity error for %q", message, reason)
	}
	if strings.Contains(message, "SYNTHETIC_") || strings.Contains(message, dir) {
		t.Fatalf("error exposed fixture contents or paths: %q", message)
	}
}
