package bench

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func fixSealInput(storedName, content string) InputFile {
	return InputFile{
		File: "SYNTHETIC_NAME_MARKER.txt", SourcePath: "SYNTHETIC_PATH_MARKER",
		StoredName: storedName,
		SHA:        fmt.Sprintf("%x", sha256.Sum256([]byte(content))),
		Bytes:      len(content), Lines: 1, Parsed: true, Content: []byte(content),
	}
}

func fixSealPackage(inputs ...InputFile) *Package {
	return &Package{
		Version:     "bench-v3",
		GeneratedAt: "2026-12-18T12:00:00+08:00",
		Inputs:      inputs,
	}
}

func parentEntryNames(t *testing.T, parent string) []string {
	t.Helper()
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names
}

func assertParentEntries(t *testing.T, parent string, want ...string) {
	t.Helper()
	sort.Strings(want)
	got := parentEntryNames(t, parent)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("parent entries = %v, want %v", got, want)
	}
}

// An existing directory that is not a case package must never be replaced or
// deleted; user notes and photos stay byte-for-byte intact.
func TestWriteCaseRefusesExistingUnrelatedDirectory(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "case")
	if err := os.MkdirAll(filepath.Join(dir, "photos"), 0o755); err != nil {
		t.Fatal(err)
	}
	notes := []byte("USER NOTES MUST SURVIVE\n")
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), notes, 0o644); err != nil {
		t.Fatal(err)
	}
	photo := []byte("SYNTHETIC_PHOTO_BYTES\n")
	if err := os.WriteFile(filepath.Join(dir, "photos", "a.jpg"), photo, 0o644); err != nil {
		t.Fatal(err)
	}

	err := WriteCase(dir, atomicSealFixture("SYNTHETIC_NEW_RAW\n"), "")
	if err == nil {
		t.Fatal("WriteCase unexpectedly replaced an unrelated existing directory")
	}
	gotNotes, readErr := os.ReadFile(filepath.Join(dir, "notes.txt"))
	if readErr != nil || !bytes.Equal(gotNotes, notes) {
		t.Fatalf("unrelated notes.txt changed or removed: %q, %v", gotNotes, readErr)
	}
	gotPhoto, readErr := os.ReadFile(filepath.Join(dir, "photos", "a.jpg"))
	if readErr != nil || !bytes.Equal(gotPhoto, photo) {
		t.Fatalf("unrelated photos/a.jpg changed or removed: %q, %v", gotPhoto, readErr)
	}
	if _, err := LoadCase(dir); err == nil {
		t.Fatal("unrelated directory was mistaken for a case package")
	}
	assertParentEntries(t, parent, "case")
}

// A valid case that also contains unmanaged files or directories must be
// rejected instead of being replaced and deleted.
func TestWriteCaseRefusesValidCaseWithUnmanagedFiles(t *testing.T) {
	cases := []struct {
		name string
		rel  string
	}{
		{name: "top-level file", rel: "interview-notes.md"},
		{name: "top-level directory", rel: "photos/a.jpg"},
		{name: "raw extra file", rel: rawDirName + "/extra-notes.txt"},
		{name: "evidence extra file", rel: evidenceDir + "/extra-notes.txt"},
		{name: "report extra file", rel: reportDir + "/extra-notes.txt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "case")
			oldRaw := "SYNTHETIC_OLD_VALID_CASE\n"
			if err := WriteCase(dir, atomicSealFixture(oldRaw), ""); err != nil {
				t.Fatal(err)
			}
			manifestBefore, err := os.ReadFile(filepath.Join(dir, manifestName))
			if err != nil {
				t.Fatal(err)
			}
			extraPath := filepath.Join(dir, filepath.FromSlash(tc.rel))
			if err := os.MkdirAll(filepath.Dir(extraPath), 0o755); err != nil {
				t.Fatal(err)
			}
			extra := []byte("UNMANAGED USER FILE\n")
			if err := os.WriteFile(extraPath, extra, 0o644); err != nil {
				t.Fatal(err)
			}

			if err := WriteCase(dir, atomicSealFixture("SYNTHETIC_NEW_RAW\n"), ""); err == nil {
				t.Fatal("WriteCase unexpectedly replaced a case directory with unmanaged entries")
			}
			loaded, err := LoadCase(dir)
			if err != nil {
				t.Fatalf("old valid case is no longer loadable: %v", err)
			}
			if len(loaded.Inputs) != 1 || string(loaded.Inputs[0].Content) != oldRaw {
				t.Fatalf("old case content changed: %+v", loaded.Inputs)
			}
			gotExtra, readErr := os.ReadFile(extraPath)
			if readErr != nil || !bytes.Equal(gotExtra, extra) {
				t.Fatalf("unmanaged file was lost: %q, %v", gotExtra, readErr)
			}
			manifestAfter, err := os.ReadFile(filepath.Join(dir, manifestName))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(manifestBefore, manifestAfter) {
				t.Fatal("rejected WriteCase changed the old manifest")
			}
			assertParentEntries(t, parent, "case")
		})
	}
}

// Invalid packages that fail the pre-publish verification must never replace
// a valid case. The checksum/byte-count cases depend on verifying the staged
// tree with LoadCase before publication.
func TestWriteCaseRejectsInvalidStagedPackage(t *testing.T) {
	contentA := "SYNTHETIC_CONTENT_A\n"
	contentB := "SYNTHETIC_CONTENT_B\n"
	wrongSHA := fixSealInput("scan.txt", contentB)
	wrongSHA.Content = []byte(contentA)
	wrongSHA.Bytes = len(contentA)
	wrongBytes := fixSealInput("scan.txt", contentA)
	wrongBytes.Bytes = len(contentA) + 7
	cases := []struct {
		name   string
		inputs []InputFile
	}{
		{name: "duplicate stored name", inputs: []InputFile{fixSealInput("scan.txt", contentA), fixSealInput("scan.txt", contentB)}},
		{name: "case-insensitive collision", inputs: []InputFile{fixSealInput("Scan.txt", contentA), fixSealInput("scan.txt", contentB)}},
		{name: "path traversal stored name", inputs: []InputFile{fixSealInput("../escape.txt", contentA)}},
		{name: "sha mismatch", inputs: []InputFile{wrongSHA}},
		{name: "bytes mismatch", inputs: []InputFile{wrongBytes}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "case")
			oldRaw := "SYNTHETIC_PREVIOUS_VALID\n"
			if err := WriteCase(dir, atomicSealFixture(oldRaw), ""); err != nil {
				t.Fatal(err)
			}
			manifestBefore, err := os.ReadFile(filepath.Join(dir, manifestName))
			if err != nil {
				t.Fatal(err)
			}

			if err := WriteCase(dir, fixSealPackage(tc.inputs...), ""); err == nil {
				t.Fatal("WriteCase unexpectedly accepted an invalid case package")
			}
			loaded, err := LoadCase(dir)
			if err != nil {
				t.Fatalf("previous valid case damaged: %v", err)
			}
			if len(loaded.Inputs) != 1 || string(loaded.Inputs[0].Content) != oldRaw {
				t.Fatalf("previous case content changed: %+v", loaded.Inputs)
			}
			manifestAfter, err := os.ReadFile(filepath.Join(dir, manifestName))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(manifestBefore, manifestAfter) {
				t.Fatal("rejected WriteCase rewrote the previous manifest")
			}
			assertParentEntries(t, parent, "case")
		})
	}
}
