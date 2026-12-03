// Package bench implements Kara's local, evidence-first terminal workbench.
// It deliberately contains no network or HTTP code: inputs are local nmap text
// files and outputs are a self-contained case directory plus Markdown dossier.
package bench

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	CertaintyConsistent = "一致"
	CertaintySingle     = "单源"
	CertaintyConflict   = "矛盾"
	CertaintyUnparsed   = "未解析"

	// Integrity states describe verification of the on-disk case package. They
	// are runtime state, not evidence, and therefore are never serialized into
	// the manifest or included in a dossier's source data.
	IntegrityStatePending  = "待校验"
	IntegrityStateVerified = "已校验"

	// Evidence statuses are deliberately not booleans. An absent result is
	// never rendered as safe: the case keeps the reason for the non-success
	// state all the way to the dossier.
	StatusObserved    = "有记录"
	StatusNoInput     = "无输入"
	StatusUnreachable = "不可达"
	StatusRejected    = "被拒"
	StatusTimeout     = "超时"
	StatusUnreviewed  = "未复核"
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
	Status string    `json:"status"`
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
	Status         string        `json:"status"`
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
	Version        string            `json:"version"`
	GeneratedAt    string            `json:"generated_at"`
	Inputs         []InputFile       `json:"inputs"`
	Lines          []RawLine         `json:"lines"`
	Unparsed       []LineRef         `json:"unparsed,omitempty"`
	Hosts          []Host            `json:"hosts"`
	Claims         []Claim           `json:"claims"`
	Rulings        []Ruling          `json:"rulings,omitempty"`
	Scope          []string          `json:"scope,omitempty"`
	Gaps           []string          `json:"gaps,omitempty"`
	Seal           string            `json:"seal,omitempty"`
	SHA256Manifest map[string]string `json:"sha256_manifest,omitempty"`
	IntegrityState string            `json:"-"`
}

// Dossier is the frozen delivery projection of the other four evidence
// objects. It contains copies, not alternate conclusions: a reviewer can
// always follow a claim's LineRef back to the immutable RawLine.
type Dossier struct {
	Version     string    `json:"version"`
	GeneratedAt string    `json:"generated_at"`
	Lines       []RawLine `json:"lines"`
	Hosts       []Host    `json:"hosts"`
	Claims      []Claim   `json:"claims"`
	Rulings     []Ruling  `json:"rulings,omitempty"`
	Scope       []string  `json:"scope,omitempty"`
	Gaps        []string  `json:"gaps"`
	Seal        string    `json:"seal"`
}

// BuildDossier makes the delivery object explicit and computes coverage gaps
// from the local scope card. It never invents a claim for a missing record.
func BuildDossier(pkg *Package) (*Dossier, error) {
	if pkg == nil {
		return nil, errors.New("案件包为空")
	}
	lines := append([]RawLine(nil), pkg.Lines...)
	hosts := append([]Host(nil), pkg.Hosts...)
	claims := append([]Claim(nil), pkg.Claims...)
	rulings := append([]Ruling(nil), pkg.Rulings...)
	gaps := append([]string(nil), pkg.Gaps...)
	if len(gaps) == 0 {
		gaps = coverageGaps(pkg.Scope, hosts)
	}
	dossier := &Dossier{
		Version:     pkg.Version,
		GeneratedAt: pkg.GeneratedAt,
		Lines:       lines,
		Hosts:       hosts,
		Claims:      claims,
		Rulings:     rulings,
		Scope:       append([]string(nil), pkg.Scope...),
		Gaps:        gaps,
	}
	body, err := json.Marshal(struct {
		Version     string    `json:"version"`
		GeneratedAt string    `json:"generated_at"`
		Lines       []RawLine `json:"lines"`
		Hosts       []Host    `json:"hosts"`
		Claims      []Claim   `json:"claims"`
		Rulings     []Ruling  `json:"rulings,omitempty"`
		Scope       []string  `json:"scope,omitempty"`
		Gaps        []string  `json:"gaps"`
	}{dossier.Version, dossier.GeneratedAt, dossier.Lines, dossier.Hosts, dossier.Claims, dossier.Rulings, dossier.Scope, dossier.Gaps})
	if err != nil {
		return nil, fmt.Errorf("计算证据册封印失败: %w", err)
	}
	digest := sha256.Sum256(body)
	dossier.Seal = hex.EncodeToString(digest[:])
	return dossier, nil
}

func coverageGaps(scope []string, hosts []Host) []string {
	if len(scope) == 0 {
		return []string{"未建立范围卡：覆盖范围不可判断"}
	}
	covered := make([]*net.IPNet, 0, len(hosts))
	for _, host := range hosts {
		ip := net.ParseIP(strings.TrimSpace(host.IP))
		if ip == nil {
			continue
		}
		covered = append(covered, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
	}
	gaps := make([]string, 0, len(scope))
	for _, entry := range scope {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		_, network, err := net.ParseCIDR(entry)
		if err != nil {
			gaps = append(gaps, entry+"（范围格式未解析）")
			continue
		}
		found := false
		for _, item := range covered {
			if network.Contains(item.IP) {
				found = true
				break
			}
		}
		if !found {
			gaps = append(gaps, entry+"（无记录）")
		}
	}
	if len(gaps) == 0 {
		gaps = []string{"无覆盖缺口（仅表示范围内存在记录，不表示安全）"}
	}
	return gaps
}

func newPackage() *Package {
	return &Package{Version: "bench-v2", GeneratedAt: time.Now().Format(time.RFC3339)}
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
