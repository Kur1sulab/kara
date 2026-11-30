// Package bench implements Kara's local, evidence-first terminal workbench.
// It deliberately contains no network or HTTP code: inputs are local nmap text
// files and outputs are a self-contained case directory plus Markdown dossier.
package bench

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	CertaintyConsistent = "一致"
	CertaintySingle     = "单源"
	CertaintyConflict   = "矛盾"
	CertaintyUnparsed   = "未解析"
)

// RawLine is the immutable, smallest evidence unit. Raw excludes only the
// line-ending bytes; all other source characters are retained verbatim.
type RawLine struct {
	ID   string `json:"id"`
	File string `json:"file"`
	Line int    `json:"no"`
	Raw  string `json:"raw"`
	SHA  string `json:"sha"`
}

// LineRef points back to an immutable RawLine.
type LineRef struct {
	ID   string `json:"id"`
	File string `json:"file"`
	Line int    `json:"no"`
}

// InputFile records the source file without changing its contents. Content is
// kept in memory for exact archival and excluded from JSON manifests.
type InputFile struct {
	File       string `json:"file"`
	SourcePath string `json:"source_path,omitempty"`
	SHA        string `json:"sha"`
	Bytes      int    `json:"bytes"`
	Lines      int    `json:"lines"`
	Parsed     bool   `json:"parsed"`
	Error      string `json:"error,omitempty"`
	StoredName string `json:"stored_name,omitempty"`
	Content    []byte `json:"-"`
}

// Observation is one machine-parsed port row. It remains subordinate to the
// raw line that produced it.
type Observation struct {
	State   string  `json:"state"`
	Service string  `json:"service,omitempty"`
	Detail  string  `json:"detail,omitempty"`
	Source  LineRef `json:"source"`
}

// Host groups records by IP only. Names remain a set of observed aliases.
type Host struct {
	IP     string    `json:"ip"`
	Names  []string  `json:"names,omitempty"`
	SeenIn []LineRef `json:"seen_in"`
}

// Claim is a machine conclusion. A claim is never created without support.
type Claim struct {
	ID             string        `json:"id"`
	HostIP         string        `json:"host"`
	Port           int           `json:"port"`
	Protocol       string        `json:"protocol"`
	Statement      string        `json:"statement"`
	Support        []LineRef     `json:"support"`
	Certainty      string        `json:"certainty"`
	UncertainMarks []string      `json:"uncertain_marks,omitempty"`
	Observations   []Observation `json:"observations"`
	Reviewed       bool          `json:"reviewed"`
}

// Ruling is a human decision kept separate from machine-produced Claim data.
type Ruling struct {
	ClaimID string `json:"claim"`
	Choice  string `json:"choice"`
	By      string `json:"by"`
	At      string `json:"at"`
	Note    string `json:"note,omitempty"`
}

// Package is the complete local case package.
type Package struct {
	Version     string      `json:"version"`
	GeneratedAt string      `json:"generated_at"`
	Inputs      []InputFile `json:"inputs"`
	Lines       []RawLine   `json:"lines"`
	Unparsed    []LineRef   `json:"unparsed,omitempty"`
	Hosts       []Host      `json:"hosts"`
	Claims      []Claim     `json:"claims"`
	Rulings     []Ruling    `json:"rulings,omitempty"`
	Seal        string      `json:"seal,omitempty"`
}

func newPackage() *Package {
	return &Package{Version: "bench-v1", GeneratedAt: time.Now().Format(time.RFC3339)}
}

func lineRef(line RawLine) LineRef {
	return LineRef{ID: line.ID, File: line.File, Line: line.Line}
}

func digestBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func shortDigest(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

func validateChoice(choice string) (string, error) {
	choice = strings.TrimSpace(choice)
	switch choice {
	case "采信左", "left":
		return "采信左", nil
	case "采信右", "right":
		return "采信右", nil
	case "存疑", "uncertain", "疑":
		return "存疑", nil
	default:
		return "", fmt.Errorf("无效裁定选项 %q（可用：采信左、采信右、存疑）", choice)
	}
}

// AddRuling validates and appends a signed human decision. A missing timestamp
// is filled from the local clock; a missing signer is always an error.
func AddRuling(pkg *Package, ruling Ruling) error {
	if pkg == nil {
		return errors.New("案件包为空")
	}
	if strings.TrimSpace(ruling.ClaimID) == "" {
		return errors.New("裁定缺少断言 ID")
	}
	found := false
	for _, claim := range pkg.Claims {
		if claim.ID == ruling.ClaimID {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("裁定引用不存在的断言 %q", ruling.ClaimID)
	}
	if strings.TrimSpace(ruling.By) == "" {
		return errors.New("裁定必须署名（by）")
	}
	choice, err := validateChoice(ruling.Choice)
	if err != nil {
		return err
	}
	ruling.Choice = choice
	ruling.By = strings.TrimSpace(ruling.By)
	if strings.TrimSpace(ruling.At) == "" {
		ruling.At = time.Now().Format(time.RFC3339)
	} else if _, err := time.Parse(time.RFC3339, strings.TrimSpace(ruling.At)); err != nil {
		return fmt.Errorf("裁定时间必须是 RFC3339: %w", err)
	} else {
		ruling.At = strings.TrimSpace(ruling.At)
	}
	pkg.Rulings = append(pkg.Rulings, ruling)
	return nil
}

func rulingFor(pkg *Package, claimID string) []Ruling {
	var out []Ruling
	for _, ruling := range pkg.Rulings {
		if ruling.ClaimID == claimID {
			out = append(out, ruling)
		}
	}
	return out
}
