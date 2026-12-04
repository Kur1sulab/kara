package parity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join("testdata", "mock_matrix.jsonl")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParityCompareGoldenFixture(t *testing.T) {
	golden := fixture(t)
	if err := Compare(golden, golden); err != nil {
		t.Fatalf("identical fixture: %v", err)
	}
}

func TestParityCompareRejectsMissingRecord(t *testing.T) {
	golden := fixture(t)
	lines := splitLines(golden)
	// Keep comments and remove the final JSON record.
	var actual []byte
	jsonLines := 0
	for _, line := range lines {
		if len(line) > 0 && line[0] != '#' {
			jsonLines++
			if jsonLines == 6 {
				continue
			}
		}
		actual = append(actual, line...)
		actual = append(actual, '\n')
	}
	err := Compare(golden, actual)
	if err == nil || !contains(err.Error(), "record count") {
		t.Fatalf("missing record must fail explicitly, got %v", err)
	}
}

func TestParityCompareRejectsFieldDifference(t *testing.T) {
	golden := fixture(t)
	actual := []byte(strings.Replace(string(golden), "存活复验通过 5 个", "存活复验通过 4 个", 1))
	err := Compare(golden, actual)
	if err == nil || !contains(err.Error(), "record 4 field $.message") {
		t.Fatalf("field drift must name field, got %v", err)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
