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

func atomicSealFixture(content string) *Package {
	return &Package{
		Version:     "bench-v3",
		GeneratedAt: "2026-12-18T10:00:00+08:00",
		Inputs: []InputFile{{
			File: "scan.txt", SourcePath: "SYNTHETIC_PATH_MARKER", StoredName: "scan.txt",
			SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(content))), Bytes: len(content),
			Lines: 1, Parsed: true, Content: []byte(content),
		}},
	}
}

func assertSealDirectoryOnlyContains(t *testing.T, parent string, allowed ...string) {
	t.Helper()
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	want := strings.Join(allowed, ",")
	if got := strings.Join(names, ","); got != want {
		t.Fatalf("staging leftovers in %s: got [%s], want [%s]", parent, got, want)
	}
}

// A failed WriteCase must not touch the previously sealed case. The second
// input has a filename no filesystem accepts, so the writer fails after it
// has already written the first input and before manifest publication.
func TestWriteCaseFailureBeforeManifestPreservesPreviousCase(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "case")
	oldRaw := "SYNTHETIC_OLD_CASE_RAW\n"
	if err := WriteCase(dir, atomicSealFixture(oldRaw), ""); err != nil {
		t.Fatal(err)
	}
	manifestBefore, err := os.ReadFile(filepath.Join(dir, manifestName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCase(dir); err != nil {
		t.Fatalf("baseline case is invalid: %v", err)
	}

	newRaw := "SYNTHETIC_NEW_CASE_RAW\n"
	badName := "fail-" + strings.Repeat("x", 300) + ".txt"
	failing := &Package{
		Version:     "bench-v3",
		GeneratedAt: "2026-12-18T11:00:00+08:00",
		Inputs: []InputFile{
			{
				File: "scan.txt", StoredName: "scan.txt",
				SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(newRaw))), Bytes: len(newRaw),
				Lines: 1, Parsed: true, Content: []byte(newRaw),
			},
			{
				File: "injected-failure.txt", StoredName: badName,
				SHA: fmt.Sprintf("%x", sha256.Sum256([]byte("x"))), Bytes: 1,
				Lines: 1, Parsed: true, Content: []byte("x"),
			},
		},
	}
	if err := WriteCase(dir, failing, ""); err == nil {
		t.Fatal("WriteCase unexpectedly succeeded with an unwritable raw filename")
	}

	loaded, err := LoadCase(dir)
	if err != nil {
		t.Fatalf("failed WriteCase damaged the previous valid case: %v", err)
	}
	if len(loaded.Inputs) != 1 || string(loaded.Inputs[0].Content) != oldRaw {
		t.Fatalf("previous case content changed after failed WriteCase: %+v", loaded.Inputs)
	}
	rawOnDisk, err := os.ReadFile(filepath.Join(dir, rawDirName, "scan.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(rawOnDisk) != oldRaw {
		t.Fatalf("previous raw file was overwritten by failed WriteCase: %q", rawOnDisk)
	}
	manifestAfter, err := os.ReadFile(filepath.Join(dir, manifestName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(manifestBefore, manifestAfter) {
		t.Fatal("failed WriteCase rewrote the previous manifest")
	}
	assertSealDirectoryOnlyContains(t, parent, "case")
}

// A failed write into a brand-new target must not leave anything that could
// be mistaken for a case package.
func TestWriteCaseFailureLeavesNoPartialTarget(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "case")
	raw := "SYNTHETIC_PARTIAL_RAW\n"
	badName := "fail-" + strings.Repeat("y", 300) + ".txt"
	pkg := &Package{
		Version:     "bench-v3",
		GeneratedAt: "2026-12-18T11:00:00+08:00",
		Inputs: []InputFile{
			{
				File: "scan.txt", StoredName: "scan.txt",
				SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), Bytes: len(raw),
				Lines: 1, Parsed: true, Content: []byte(raw),
			},
			{
				File: "injected-failure.txt", StoredName: badName,
				SHA: fmt.Sprintf("%x", sha256.Sum256([]byte("x"))), Bytes: 1,
				Lines: 1, Parsed: true, Content: []byte("x"),
			},
		},
	}
	if err := WriteCase(dir, pkg, ""); err == nil {
		t.Fatal("WriteCase unexpectedly succeeded with an unwritable raw filename")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("failed WriteCase left a target directory behind (stat err=%v)", err)
	}
	if got, err := LoadCase(dir); err == nil || got != nil {
		t.Fatalf("failed WriteCase left a loadable partial case: %+v", got)
	}
	assertSealDirectoryOnlyContains(t, parent)
}

func TestWriteCaseAtomicPublishAndResealRoundTrip(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "case")
	firstRaw := "SYNTHETIC_FIRST_RAW\n"
	first := atomicSealFixture(firstRaw)
	if err := WriteCase(dir, first, ""); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCase(dir)
	if err != nil {
		t.Fatalf("immediate LoadCase after WriteCase failed: %v", err)
	}
	if loaded.Version != PackageVersion {
		t.Fatalf("sealed version = %q, want %q", loaded.Version, PackageVersion)
	}
	if loaded.IntegrityState != IntegrityStateVerified {
		t.Fatalf("integrity state = %q, want %q", loaded.IntegrityState, IntegrityStateVerified)
	}
	if len(loaded.Inputs) != 1 || string(loaded.Inputs[0].Content) != firstRaw {
		t.Fatalf("raw content not preserved: %+v", loaded.Inputs)
	}

	manifestData, err := os.ReadFile(filepath.Join(dir, manifestName))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Version        string            `json:"version"`
		SHA256Manifest map[string]string `json:"sha256_manifest"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Version != PackageVersion {
		t.Fatalf("manifest version = %q, want %q", manifest.Version, PackageVersion)
	}
	if len(manifest.SHA256Manifest) != 3 {
		t.Fatalf("manifest sha256_manifest entries = %d, want 3: %+v", len(manifest.SHA256Manifest), manifest.SHA256Manifest)
	}
	for _, name := range []string{decisionsPath, dossierPath, rulingsPath} {
		sealed, ok := manifest.SHA256Manifest[name]
		if !ok || sealed == "" {
			t.Fatalf("manifest missing digest for %s", name)
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := digestBytes(data); got != sealed {
			t.Fatalf("manifest digest for %s = %q, file digest = %q", name, sealed, got)
		}
		if got := loaded.SHA256Manifest[name]; got != sealed {
			t.Fatalf("loaded manifest digest for %s = %q, want %q", name, got, sealed)
		}
	}
	assertSealDirectoryOnlyContains(t, parent, "case")

	secondRaw := "SYNTHETIC_SECOND_RAW\n"
	if err := WriteCase(dir, atomicSealFixture(secondRaw), ""); err != nil {
		t.Fatalf("reseal over existing valid case failed: %v", err)
	}
	resealed, err := LoadCase(dir)
	if err != nil {
		t.Fatalf("LoadCase after reseal failed: %v", err)
	}
	if len(resealed.Inputs) != 1 || string(resealed.Inputs[0].Content) != secondRaw {
		t.Fatalf("resealed case did not publish the new content: %+v", resealed.Inputs)
	}
	assertSealDirectoryOnlyContains(t, parent, "case")
}

func TestWriteCaseSuccessKeepsLegacyCasesReadable(t *testing.T) {
	for _, version := range []string{"bench-v1", "bench-v2"} {
		t.Run(version, func(t *testing.T) {
			dir := writeLegacyCaseFixture(t, version)
			legacy, err := LoadCase(dir)
			if err != nil {
				t.Fatalf("legacy %s case rejected: %v", version, err)
			}
			if legacy.Version != version || legacy.IntegrityState != IntegrityStateVerified {
				t.Fatalf("legacy %s case decoded as %q / %q", version, legacy.Version, legacy.IntegrityState)
			}
			pkg := atomicSealFixture("SYNTHETIC_LEGACY_RESEAL_RAW\n")
			pkg.Version = version
			if err := WriteCase(dir, pkg, ""); err != nil {
				t.Fatalf("resealing legacy %s case failed: %v", version, err)
			}
			resealed, err := LoadCase(dir)
			if err != nil {
				t.Fatalf("resealed legacy %s case failed LoadCase: %v", version, err)
			}
			if resealed.Version != PackageVersion {
				t.Fatalf("resealed legacy %s version = %q, want %q", version, resealed.Version, PackageVersion)
			}
			if _, err := os.Stat(filepath.Join(dir, reportDir, "rulings.html")); err != nil {
				t.Fatalf("resealed legacy %s case lacks the static ruling book: %v", version, err)
			}
		})
	}
}
