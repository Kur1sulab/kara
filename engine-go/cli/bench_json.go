package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kur1sulab/kara/engine-go/bench"
)

type benchMachineDocument struct {
	Format      string              `json:"format"`
	Entrypoint  string              `json:"entrypoint"`
	Command     string              `json:"command"`
	Section     string              `json:"section"`
	ViewState   string              `json:"view_state"`
	CasePath    string              `json:"case_path,omitempty"`
	ExportPath  string              `json:"export_path,omitempty"`
	RulingsPath string              `json:"rulings_path,omitempty"`
	Counts      benchMachineCounts  `json:"counts"`
	Inputs      []benchMachineInput `json:"inputs"`
	Hosts       []benchMachineHost  `json:"hosts"`
	Claims      []benchMachineClaim `json:"claims"`
	Receipt     benchMachineReceipt `json:"receipt"`
}

type benchMachineError struct {
	Format     string `json:"format"`
	Entrypoint string `json:"entrypoint"`
	Command    string `json:"command"`
	ViewState  string `json:"view_state"`
	Stage      string `json:"stage"`
	Error      string `json:"error"`
}

type benchMachineCounts struct {
	Materials  int `json:"materials"`
	RawLines   int `json:"raw_lines"`
	Hosts      int `json:"hosts"`
	Claims     int `json:"claims"`
	Reviewed   int `json:"reviewed"`
	Unreviewed int `json:"unreviewed"`
	Unparsed   int `json:"unparsed"`
	Conflicts  int `json:"unresolved_conflicts"`
}

type benchMachineInput struct {
	File   string `json:"file"`
	Bytes  int    `json:"bytes"`
	Lines  int    `json:"lines"`
	SHA256 string `json:"sha256"`
	State  string `json:"state"`
}

type benchMachineRef struct {
	ID        string `json:"id"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Available bool   `json:"available"`
	Raw       string `json:"raw,omitempty"`
}

type benchMachineHost struct {
	IP      string            `json:"ip"`
	Names   []string          `json:"names"`
	Records []benchMachineRef `json:"records"`
}

type benchMachineRuling struct {
	ID       string                       `json:"id,omitempty"`
	Choice   string                       `json:"choice"`
	By       string                       `json:"by"`
	At       string                       `json:"at"`
	Reason   string                       `json:"reason,omitempty"`
	Note     string                       `json:"note,omitempty"`
	Evidence []benchMachineRulingEvidence `json:"evidence"`
}

// benchMachineRulingEvidence carries the line number under both names: `line`
// matches the support refs in this document, `no` matches LineRef's own
// manifest field (RawLine.no).
type benchMachineRulingEvidence struct {
	ID        string `json:"id"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	No        int    `json:"no"`
	Available bool   `json:"available"`
	Raw       string `json:"raw,omitempty"`
}

type benchMachineClaim struct {
	ID            string               `json:"id"`
	Host          string               `json:"host"`
	Port          int                  `json:"port"`
	Protocol      string               `json:"protocol"`
	Statement     string               `json:"statement"`
	Certainty     string               `json:"certainty"`
	Status        string               `json:"status"`
	EvidenceState string               `json:"evidence_state"`
	Support       []benchMachineRef    `json:"support"`
	Rulings       []benchMachineRuling `json:"rulings"`
}

type benchMachineReceipt struct {
	TotalMaterial       int    `json:"total_material"`
	PendingMaterial     int    `json:"pending_material"`
	Unreviewed          int    `json:"unreviewed_claims"`
	Unparsed            int    `json:"unparsed_lines"`
	Integrity           string `json:"integrity"`
	NetworkVerification string `json:"network_verification"`
	VerificationNote    string `json:"verification_note"`
	NextStep            string `json:"next_step"`
	ExitCodeMeaning     string `json:"exit_code_meaning"`
}

func printBenchJSON(pkg *bench.Package, options bench.ViewOptions, caseDir, exportPath string) error {
	filtered := bench.FilterPackage(pkg, options.Query)
	doc := buildBenchMachineDocument(pkg, filtered, options, caseDir, exportPath)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}

func printBenchJSONError(stage string, err error) {
	doc := benchMachineError{
		Format:     "json",
		Entrypoint: activeEntrypoint,
		Command:    "bench",
		ViewState:  "error",
		Stage:      stage,
		Error:      redactText(err.Error()),
	}
	data, marshalErr := json.Marshal(doc)
	if marshalErr != nil {
		// All fields above are strings. Keep the JSON-only contract even if a
		// future field changes its type unexpectedly.
		fmt.Printf("{\"format\":\"json\",\"entrypoint\":%q,\"command\":\"bench\",\"view_state\":\"error\",\"stage\":%q,\"error\":\"serialization failed\"}\n", activeEntrypoint, stage)
		return
	}
	fmt.Println(string(data))
}

func redactText(value string) string {
	return bench.RedactText(value)
}

func buildBenchMachineDocument(original, pkg *bench.Package, options bench.ViewOptions, caseDir, exportPath string) benchMachineDocument {
	lines := make(map[string]bench.RawLine, len(pkg.Lines))
	for _, line := range pkg.Lines {
		lines[line.ID] = line
	}
	counts := benchMachineCounts{
		Materials: len(pkg.Inputs),
		RawLines:  len(pkg.Lines),
		Hosts:     len(pkg.Hosts),
		Claims:    len(pkg.Claims),
		Unparsed:  len(pkg.Unparsed),
	}
	for _, claim := range pkg.Claims {
		if benchClaimReviewed(pkg, claim.ID) {
			counts.Reviewed++
		} else {
			counts.Unreviewed++
		}
		if claim.Certainty == bench.CertaintyConflict && !benchClaimReviewed(pkg, claim.ID) {
			counts.Conflicts++
		}
	}
	doc := benchMachineDocument{
		Format:      "json",
		Entrypoint:  activeEntrypoint,
		Command:     "bench",
		Section:     benchSectionName(options.Section),
		ViewState:   benchViewState(pkg),
		CasePath:    redactText(filepath.Clean(caseDir)),
		ExportPath:  redactText(exportPath),
		RulingsPath: benchRulingBookPath(caseDir),
		Counts:      counts,
		Inputs:      make([]benchMachineInput, 0, len(pkg.Inputs)),
		Hosts:       make([]benchMachineHost, 0, len(pkg.Hosts)),
		Claims:      make([]benchMachineClaim, 0, len(pkg.Claims)),
	}
	for _, input := range pkg.Inputs {
		state := "已解析"
		if !input.Parsed {
			state = "未解析"
		}
		doc.Inputs = append(doc.Inputs, benchMachineInput{File: redactText(input.File), Bytes: input.Bytes, Lines: input.Lines, SHA256: input.SHA, State: state})
	}
	for _, host := range pkg.Hosts {
		item := benchMachineHost{IP: host.IP, Names: append([]string(nil), host.Names...), Records: make([]benchMachineRef, 0, len(host.SeenIn))}
		for _, ref := range host.SeenIn {
			item.Records = append(item.Records, machineRef(lines, ref))
		}
		doc.Hosts = append(doc.Hosts, item)
	}
	for _, claim := range pkg.Claims {
		evidenceOK := claimHasRawEvidence(lines, claim.Support)
		status := "未复核"
		if evidenceOK && benchClaimReviewed(pkg, claim.ID) {
			status = "已复核"
		}
		evidenceState := "unknown"
		if evidenceOK {
			evidenceState = "passive"
		}
		item := benchMachineClaim{
			ID:            claim.ID,
			Host:          claim.HostIP,
			Port:          claim.Port,
			Protocol:      claim.Protocol,
			Statement:     redactText(claim.Statement),
			Certainty:     claim.Certainty,
			Status:        status,
			EvidenceState: evidenceState,
			Support:       make([]benchMachineRef, 0, len(claim.Support)),
			Rulings:       make([]benchMachineRuling, 0),
		}
		for _, ref := range claim.Support {
			item.Support = append(item.Support, machineRef(lines, ref))
		}
		for _, ruling := range pkg.Rulings {
			if ruling.ClaimID == claim.ID {
				item.Rulings = append(item.Rulings, machineRuling(lines, ruling))
			}
		}
		doc.Claims = append(doc.Claims, item)
	}
	doc.Receipt = benchMachineReceipt{
		TotalMaterial:       len(pkg.Inputs),
		PendingMaterial:     countPendingMaterial(pkg),
		Unreviewed:          counts.Unreviewed,
		Unparsed:            len(pkg.Unparsed),
		Integrity:           "原始文件 SHA-256 已记录；案件包读取时校验 manifest 与归档文件",
		NetworkVerification: "未执行",
		VerificationNote:    "进程退出码仅表示本地整理流程完成，不表示请求成功或已验证",
		NextStep:            nextBenchStep(pkg),
		ExitCodeMeaning:     "0=本地读写与渲染流程完成，不代表网络请求成功",
	}
	if strings.TrimSpace(options.Query) != "" {
		doc.Receipt.NextStep = fmt.Sprintf("当前筛选“%s”；导出仅应包含当前筛选结果", redactText(strings.TrimSpace(options.Query)))
	}
	_ = original
	return doc
}

func machineRef(lines map[string]bench.RawLine, ref bench.LineRef) benchMachineRef {
	line, ok := lines[ref.ID]
	return benchMachineRef{ID: ref.ID, File: redactText(ref.File), Line: ref.Line, Available: ok && line.File == ref.File && line.Line == ref.Line, Raw: func() string {
		if !ok || line.File != ref.File || line.Line != ref.Line {
			return ""
		}
		return redactText(line.Raw)
	}()}
}

// benchRulingBookPath exposes report/rulings.html only when the case actually
// holds it, so a legacy bench-v1/v2 package without a ruling book does not
// advertise a path that does not exist.
func benchRulingBookPath(caseDir string) string {
	if strings.TrimSpace(caseDir) == "" {
		return ""
	}
	path := filepath.Join(filepath.Clean(caseDir), "report", "rulings.html")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return redactText(path)
}

func machineRuling(lines map[string]bench.RawLine, ruling bench.Ruling) benchMachineRuling {
	item := benchMachineRuling{
		ID:       ruling.ID,
		Choice:   ruling.Choice,
		By:       redactText(ruling.By),
		At:       ruling.At,
		Reason:   redactText(ruling.Reason),
		Note:     redactText(ruling.Note),
		Evidence: make([]benchMachineRulingEvidence, 0, len(ruling.Evidence)),
	}
	for _, ref := range ruling.Evidence {
		line, ok := lines[ref.ID]
		match := ok && line.File == ref.File && line.Line == ref.Line
		entry := benchMachineRulingEvidence{ID: ref.ID, File: redactText(ref.File), Line: ref.Line, No: ref.Line, Available: match}
		if match {
			entry.Raw = redactText(line.Raw)
		}
		item.Evidence = append(item.Evidence, entry)
	}
	return item
}

func claimHasRawEvidence(lines map[string]bench.RawLine, refs []bench.LineRef) bool {
	if len(refs) == 0 {
		return false
	}
	for _, ref := range refs {
		line, ok := lines[ref.ID]
		if !ok || line.File != ref.File || line.Line != ref.Line {
			return false
		}
	}
	return true
}

func benchClaimReviewed(pkg *bench.Package, id string) bool {
	for _, claim := range pkg.Claims {
		if claim.ID == id && claim.Reviewed {
			return true
		}
	}
	for _, ruling := range pkg.Rulings {
		if ruling.ClaimID == id {
			return true
		}
	}
	return false
}

func benchViewState(pkg *bench.Package) string {
	if pkg == nil || len(pkg.Inputs) == 0 {
		return "empty"
	}
	if len(pkg.Unparsed) > 0 {
		return "degraded"
	}
	lines := make(map[string]bench.RawLine, len(pkg.Lines))
	for _, line := range pkg.Lines {
		lines[line.ID] = line
	}
	for _, input := range pkg.Inputs {
		if !input.Parsed {
			return "degraded"
		}
	}
	for _, claim := range pkg.Claims {
		if !claimHasRawEvidence(lines, claim.Support) {
			return "degraded"
		}
	}
	return "ready"
}

func countPendingMaterial(pkg *bench.Package) int {
	pending := 0
	for _, input := range pkg.Inputs {
		if !input.Parsed {
			pending++
		}
	}
	return pending
}

func nextBenchStep(pkg *bench.Package) string {
	if pkg == nil || len(pkg.Inputs) == 0 {
		return "导入本地案件记录；不要把空包解释为安全"
	}
	if benchViewState(pkg) != "ready" {
		return "补齐或复核不可读/未解析的原始记录"
	}
	for _, claim := range pkg.Claims {
		if !benchClaimReviewed(pkg, claim.ID) {
			return "人工复核并为断言留下署名裁定"
		}
	}
	return "检查当前筛选后导出交付包"
}

func benchSectionName(section string) string {
	switch strings.ToLower(strings.TrimSpace(section)) {
	case "inbox", "收件箱":
		return "inbox"
	case "hosts", "assets", "资产图":
		return "hosts"
	case "claims", "queue", "证据队列":
		return "claims"
	case "dossier", "delivery", "交付包", "":
		return "dossier"
	default:
		return ""
	}
}
