package bench

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	reportWithName = regexp.MustCompile(`(?i)^Nmap(?:\s+\S+)?\s+scan report for\s+(.+?)\s+\(([^)]+)\)\s*$`)
	reportWithIP   = regexp.MustCompile(`(?i)^Nmap(?:\s+\S+)?\s+scan report for\s+([^\s]+)\s*$`)
	portLine       = regexp.MustCompile(`^\s*([0-9]+)\/([^\s]+)\s+([^\s]+)\s+([^\s]+)(?:\s+(.*))?$`)
)

type parsedPort struct {
	ip        string
	port      int
	protocol  string
	state     string
	service   string
	detail    string
	uncertain []string
	ref       LineRef
}

// ProgressEvent describes one completed local import step. It carries no
// network state: the CLI uses it only to keep a long-running terminal import
// visibly alive.
type ProgressEvent struct {
	At      time.Time
	Elapsed time.Duration
	Stage   string
	Current int
	Total   int
	Detail  string
}

// Import reads local nmap text files and creates a case package. It never
// opens a network connection and never rewrites the source files.
func Import(paths []string) (*Package, error) {
	return ImportWithProgress(paths, nil)
}

// ImportWithProgress is Import with an optional callback after each input file.
// The callback runs synchronously on the importing goroutine, so a terminal
// renderer can update progress without introducing concurrent output or state.
func ImportWithProgress(paths []string, progress func(ProgressEvent)) (*Package, error) {
	inputs := make([]string, 0, len(paths))
	for _, path := range paths {
		if strings.TrimSpace(path) != "" {
			inputs = append(inputs, path)
		}
	}
	if len(inputs) == 0 {
		return nil, fmt.Errorf("没有输入文件")
	}
	started := time.Now()
	pkg := newPackage()
	var ports []parsedPort
	for index, path := range inputs {
		in, err := importFile(pkg, path)
		if err != nil {
			return nil, err
		}
		if in.Parsed {
			currentIP := ""
			currentHost := ""
			for i, raw := range splitTextLines(in.Content) {
				lineNo := i + 1
				id := fmt.Sprintf("line-%04d", len(pkg.Lines)+1)
				// LineRef.File names the archived source. StoredName is unique when
				// two inputs share a basename; InputFile.File still keeps the original
				// basename for the inbox view.
				ref := RawLine{ID: id, File: in.StoredName, Line: lineNo, Raw: raw, SHA: in.SHA}
				pkg.Lines = append(pkg.Lines, ref)
				trimmed := strings.TrimSpace(raw)
				if ip, name, ok := parseReport(trimmed); ok {
					currentIP, currentHost = ip, name
					addHostObservation(pkg, ip, name, lineRef(ref))
					continue
				}
				if currentIP != "" {
					if parsed, ok := parsePort(trimmed); ok {
						parsed.ip = currentIP
						parsed.ref = lineRef(ref)
						ports = append(ports, parsed)
						addHostObservation(pkg, currentIP, currentHost, lineRef(ref))
						continue
					}
					if status := statusFromLine(trimmed); status != "" {
						updateHostStatus(pkg, currentIP, status, lineRef(ref))
						continue
					}
				}
				if knownNmapLine(trimmed) || trimmed == "" {
					continue
				}
				pkg.Unparsed = append(pkg.Unparsed, lineRef(ref))
			}
		}
		in.Lines = len(splitTextLines(in.Content))
		if progress != nil {
			progress(ProgressEvent{
				At:      time.Now(),
				Elapsed: time.Since(started),
				Stage:   "读取原始文件",
				Current: index + 1,
				Total:   len(inputs),
				Detail:  filepath.Base(path),
			})
		}
	}
	buildClaims(pkg, ports)
	return pkg, nil
}

func importFile(pkg *Package, path string) (InputFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return InputFile{}, fmt.Errorf("读取 %s 失败: %w", path, err)
	}
	name := filepath.Base(path)
	in := InputFile{
		File:       name,
		SourcePath: path,
		SHA:        digestBytes(data),
		Bytes:      len(data),
		Lines:      len(splitTextLines(data)),
		Content:    data,
		Parsed:     true,
		StoredName: safeStoredName(name),
	}
	in.StoredName = uniqueStoredName(pkg.Inputs, in.StoredName)
	if !isUTF8(data) {
		in.Parsed = false
		in.Error = "无法识别为 UTF-8 nmap 文本，已保留文件但未计入结论"
	}
	pkg.Inputs = append(pkg.Inputs, in)
	return in, nil
}

func safeStoredName(name string) string {
	name = filepath.Base(name)
	if name == "." || name == string(filepath.Separator) || name == "" {
		return "input.txt"
	}
	return name
}

func uniqueStoredName(inputs []InputFile, name string) string {
	for _, input := range inputs {
		if input.StoredName != name {
			continue
		}
		ext := filepath.Ext(name)
		stem := strings.TrimSuffix(name, ext)
		for n := 2; ; n++ {
			candidate := fmt.Sprintf("%s-%d%s", stem, n, ext)
			if uniqueStoredName(inputs, candidate) == candidate {
				return candidate
			}
		}
	}
	return name
}

func isUTF8(data []byte) bool {
	// Reject UTF-16/binary input rather than silently making replacement chars
	// part of an evidence claim. The original bytes are still archived.
	return utf8.Valid(data)
}

func splitTextLines(data []byte) []string {
	text := string(data)
	parts := strings.Split(text, "\n")
	if len(parts) > 0 && parts[len(parts)-1] == "" && strings.HasSuffix(text, "\n") {
		parts = parts[:len(parts)-1]
	}
	for i := range parts {
		parts[i] = strings.TrimSuffix(parts[i], "\r")
	}
	return parts
}

func parseReport(line string) (ip, name string, ok bool) {
	// Standard nmap text prefixes the report header with the comment marker
	// "#" (for example, "# Nmap 7.94 scan report for 10.0.0.1"). Keep the
	// original line in RawLine; only normalize the parser's working copy.
	line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
	if m := reportWithName.FindStringSubmatch(line); len(m) == 3 {
		candidate := strings.TrimSpace(m[2])
		if net.ParseIP(candidate) == nil {
			return "", "", false
		}
		return candidate, strings.TrimSpace(m[1]), true
	}
	if m := reportWithIP.FindStringSubmatch(line); len(m) == 2 {
		candidate := strings.TrimSpace(m[1])
		if net.ParseIP(candidate) == nil {
			return "", "", false
		}
		return candidate, "", true
	}
	return "", "", false
}

func parsePort(line string) (parsedPort, bool) {
	m := portLine.FindStringSubmatch(line)
	if len(m) != 6 {
		return parsedPort{}, false
	}
	var port int
	if _, err := fmt.Sscanf(m[1], "%d", &port); err != nil || port < 1 || port > 65535 {
		return parsedPort{}, false
	}
	state, service, detail := m[3], m[4], strings.TrimSpace(m[5])
	var marks []string
	for _, value := range []string{state, service, detail} {
		if strings.Contains(value, "?") {
			marks = append(marks, value)
		}
	}
	return parsedPort{port: port, protocol: strings.ToLower(m[2]), state: state, service: service, detail: detail, uncertain: marks}, true
}

func knownNmapLine(line string) bool {
	lower := strings.ToLower(strings.TrimSpace(line))
	return strings.HasPrefix(lower, "starting nmap") ||
		strings.HasPrefix(lower, "nmap done") ||
		strings.HasPrefix(lower, "host is up") ||
		strings.HasPrefix(lower, "latency") ||
		strings.HasPrefix(lower, "not shown:") ||
		strings.HasPrefix(lower, "port ") ||
		strings.HasPrefix(lower, "service detection performed") ||
		strings.HasPrefix(lower, "os detection performed") ||
		strings.HasPrefix(lower, "warning:") ||
		strings.HasPrefix(lower, "nmap scan report for")
}

func statusFromLine(line string) string {
	lower := strings.ToLower(strings.TrimSpace(line))
	switch {
	case strings.Contains(lower, "host seems down"), strings.Contains(lower, "host is down"), strings.Contains(lower, "unreachable"), strings.Contains(lower, "不可达"):
		return StatusUnreachable
	case strings.Contains(lower, "connection refused"), strings.Contains(lower, "refused"), strings.Contains(lower, "被拒"):
		return StatusRejected
	case strings.Contains(lower, "timed out"), strings.Contains(lower, "timeout"), strings.Contains(lower, "超时"):
		return StatusTimeout
	case strings.Contains(lower, "filtered"), strings.Contains(lower, "未复核"), strings.Contains(lower, "unreviewed"):
		return StatusUnreviewed
	default:
		return ""
	}
}

func statusRank(status string) int {
	switch status {
	case StatusUnreachable:
		return 4
	case StatusTimeout:
		return 3
	case StatusRejected:
		return 2
	case StatusUnreviewed:
		return 1
	case StatusObserved:
		return 0
	default:
		return -1
	}
}

func updateHostStatus(pkg *Package, ip, status string, ref LineRef) {
	for i := range pkg.Hosts {
		if pkg.Hosts[i].IP != ip {
			continue
		}
		if !containsRef(pkg.Hosts[i].SeenIn, ref) {
			pkg.Hosts[i].SeenIn = append(pkg.Hosts[i].SeenIn, ref)
		}
		if statusRank(status) > statusRank(pkg.Hosts[i].Status) {
			pkg.Hosts[i].Status = status
		}
		return
	}
}

func hostStatusFor(pkg *Package, ip string) string {
	for _, host := range pkg.Hosts {
		if host.IP == ip && host.Status != "" {
			return host.Status
		}
	}
	return StatusObserved
}

func addHostObservation(pkg *Package, ip, name string, ref LineRef) {
	for i := range pkg.Hosts {
		if pkg.Hosts[i].IP != ip {
			continue
		}
		if name != "" && !contains(pkg.Hosts[i].Names, name) {
			pkg.Hosts[i].Names = append(pkg.Hosts[i].Names, name)
			sort.Strings(pkg.Hosts[i].Names)
		}
		if !containsRef(pkg.Hosts[i].SeenIn, ref) {
			pkg.Hosts[i].SeenIn = append(pkg.Hosts[i].SeenIn, ref)
		}
		return
	}
	pkg.Hosts = append(pkg.Hosts, Host{IP: ip, Names: nonEmptyNames(name), Status: StatusObserved, SeenIn: []LineRef{ref}})
	sort.Slice(pkg.Hosts, func(i, j int) bool { return pkg.Hosts[i].IP < pkg.Hosts[j].IP })
}

func nonEmptyNames(name string) []string {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	return []string{strings.TrimSpace(name)}
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func containsRef(values []LineRef, target LineRef) bool {
	for _, value := range values {
		if value.ID == target.ID {
			return true
		}
	}
	return false
}

func buildClaims(pkg *Package, ports []parsedPort) {
	type key struct {
		ip, protocol string
		port         int
	}
	groups := make(map[key][]parsedPort)
	for _, port := range ports {
		groups[key{port.ip, port.protocol, port.port}] = append(groups[key{port.ip, port.protocol, port.port}], port)
	}
	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ip != keys[j].ip {
			return keys[i].ip < keys[j].ip
		}
		if keys[i].port != keys[j].port {
			return keys[i].port < keys[j].port
		}
		return keys[i].protocol < keys[j].protocol
	})
	for i, k := range keys {
		obs := groups[k]
		claim := Claim{ID: fmt.Sprintf("claim-%04d", i+1), HostIP: k.ip, Port: k.port, Protocol: k.protocol}
		for _, p := range obs {
			claim.Support = append(claim.Support, p.ref)
			claim.Observations = append(claim.Observations, Observation{State: p.state, Service: p.service, Detail: p.detail, Source: p.ref})
			for _, mark := range p.uncertain {
				if !contains(claim.UncertainMarks, mark) {
					claim.UncertainMarks = append(claim.UncertainMarks, mark)
				}
			}
		}
		claim.Certainty = certaintyFor(claim.Observations)
		claim.Status = statusForObservations(claim.Observations, hostStatusFor(pkg, k.ip))
		claim.Statement = claimStatement(claim)
		pkg.Claims = append(pkg.Claims, claim)
	}
	for _, host := range pkg.Hosts {
		if host.Status == "" || host.Status == StatusObserved {
			continue
		}
		if hasClaimForHost(pkg.Claims, host.IP) {
			continue
		}
		support := hostStatusSupport(pkg, host)
		pkg.Claims = append(pkg.Claims, Claim{
			ID:        fmt.Sprintf("claim-%04d", len(pkg.Claims)+1),
			HostIP:    host.IP,
			Statement: fmt.Sprintf("%s %s", host.IP, host.Status),
			Support:   support,
			Certainty: CertaintySingle,
			Status:    host.Status,
		})
	}
}

// hostStatusSupport selects only the raw lines that state the host status.
// Host.SeenIn also contains the report header, which identifies the host but
// does not support a claim such as "不可达".
func hostStatusSupport(pkg *Package, host Host) []LineRef {
	lines := lineByID(pkg)
	support := make([]LineRef, 0, len(host.SeenIn))
	for _, ref := range host.SeenIn {
		line, ok := lines[ref.ID]
		if !ok || statusFromLine(line.Raw) != host.Status {
			continue
		}
		support = append(support, ref)
	}
	return support
}

func hasClaimForHost(claims []Claim, ip string) bool {
	for _, claim := range claims {
		if claim.HostIP == ip {
			return true
		}
	}
	return false
}

func statusForObservations(observations []Observation, hostStatus string) string {
	if hostStatus != "" && hostStatus != StatusObserved {
		return hostStatus
	}
	if len(observations) == 0 {
		return StatusUnreviewed
	}
	for _, observation := range observations {
		switch strings.ToLower(observation.State) {
		case "closed", "refused":
			return StatusRejected
		case "filtered", "open|filtered":
			return StatusUnreviewed
		}
		if status := statusFromLine(observation.Detail); status != "" {
			return status
		}
	}
	return StatusObserved
}

func certaintyFor(obs []Observation) string {
	if len(obs) == 0 {
		return CertaintyUnparsed
	}
	if len(obs) == 1 {
		return CertaintySingle
	}
	first := observationKey(obs[0])
	for _, item := range obs[1:] {
		if observationKey(item) != first {
			return CertaintyConflict
		}
	}
	return CertaintyConsistent
}

func observationKey(obs Observation) string {
	return strings.Join([]string{obs.State, obs.Service, obs.Detail}, "\x00")
}

func claimStatement(claim Claim) string {
	if len(claim.Observations) == 0 {
		return fmt.Sprintf("%s:%d 未解析", claim.HostIP, claim.Port)
	}
	first := claim.Observations[0]
	state := map[string]string{
		"open":          "开放",
		"closed":        "关闭",
		"filtered":      "被过滤",
		"open|filtered": "开放或被过滤",
	}[strings.ToLower(first.State)]
	if state == "" {
		state = first.State
	}
	service := first.Service
	if service == "" {
		service = "服务未解析"
	}
	statement := fmt.Sprintf("%s:%d %s，服务 %s", claim.HostIP, claim.Port, state, service)
	if claim.Certainty == CertaintyConflict {
		statement += "（存在冲突记录）"
	}
	if len(claim.UncertainMarks) > 0 {
		statement += "（含未确认标记）"
	}
	return statement
}

// ReadAllInputFiles returns copies of the archived source bytes for use by the
// dossier writer. It is intentionally local-only.
func ReadAllInputFiles(pkg *Package) []InputFile {
	if pkg == nil {
		return nil
	}
	out := make([]InputFile, len(pkg.Inputs))
	copy(out, pkg.Inputs)
	return out
}

// scannerLineCount is retained for callers that need a streaming line count.
func scannerLineCount(data []byte) int {
	s := bufio.NewScanner(strings.NewReader(string(data)))
	count := 0
	for s.Scan() {
		count++
	}
	return count
}
