package bench

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

func lineByID(pkg *Package) map[string]RawLine {
	out := make(map[string]RawLine, len(pkg.Lines))
	for _, line := range pkg.Lines {
		out[line.ID] = line
	}
	return out
}

func sourceLabel(ref LineRef) string {
	return fmt.Sprintf("%s 第 %d 行", ref.File, ref.Line)
}

func rawForRef(lines map[string]RawLine, ref LineRef) string {
	// Only a ref that agrees with the RawLine's own file and line number may
	// be labelled with its text; anything else is shown as not loaded.
	if line, ok := lines[ref.ID]; ok && line.File == ref.File && line.Line == ref.Line {
		return line.Raw
	}
	return "（原始行未载入）"
}

func escapeTable(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func claimRulingText(pkg *Package, claimID string) string {
	var values []string
	for _, ruling := range pkg.Rulings {
		if ruling.ClaimID == claimID {
			value := fmt.Sprintf("%s（%s，%s）", ruling.Choice, ruling.By, ruling.At)
			if ruling.Note != "" {
				value += "：" + ruling.Note
			}
			values = append(values, value)
		}
	}
	if len(values) == 0 {
		return "未裁定"
	}
	return strings.Join(values, "；")
}

// packageHasRulingBook reports whether the static ruling book belongs to this
// package: new sealed cases (bench-v3) always carry one, and a legacy case
// only when its manifest already sealed it.
func packageHasRulingBook(pkg *Package) bool {
	if pkg == nil {
		return false
	}
	if pkg.Version == PackageVersion {
		return true
	}
	_, sealed := pkg.SHA256Manifest[rulingsPath]
	return sealed
}

// RenderDossier renders a self-contained Markdown evidence book. Every claim
// includes all source anchors and the exact raw text available in the package.
// Seal is SHA-256 over the dossier body before the seal line is appended.
func RenderDossier(pkg *Package) (string, error) {
	if pkg == nil {
		return "", fmt.Errorf("案件包为空")
	}
	lines := lineByID(pkg)
	var b strings.Builder
	b.WriteString("# Kara 证据册\n\n")
	b.WriteString("- 工作模式：本地离线整理（运行时无外联）\n")
	b.WriteString(fmt.Sprintf("- 生成时间：%s\n", pkg.GeneratedAt))
	b.WriteString("- 机器结论与人工裁定分开保存；未复核不等于不存在。\n")
	state := pkg.IntegrityState
	if state == "" {
		state = IntegrityStatePending
	}
	b.WriteString(fmt.Sprintf("- 完整性状态：%s（sha256-manifest 在案件包读取时校验）\n\n", state))
	b.WriteString("## 对账单\n\n")
	b.WriteString("| 项目 | 数量 |\n|---|---:|\n")
	b.WriteString(fmt.Sprintf("| 收件文件 | %d |\n", len(pkg.Inputs)))
	b.WriteString(fmt.Sprintf("| 原始行 | %d |\n", len(pkg.Lines)))
	b.WriteString(fmt.Sprintf("| 主机 | %d |\n", len(pkg.Hosts)))
	b.WriteString(fmt.Sprintf("| 断言 | %d |\n", len(pkg.Claims)))
	b.WriteString(fmt.Sprintf("| 已复核 / 未复核 | %d / %d |\n", reviewedClaims(pkg), len(pkg.Claims)-reviewedClaims(pkg)))
	b.WriteString(fmt.Sprintf("| 待裁定矛盾 | %d |\n\n", unresolvedConflicts(pkg)))

	b.WriteString("## 收件箱：输入清单\n\n")
	b.WriteString("| 文件 | SHA-256 | 字节 | 行数 | 状态 |\n|---|---|---:|---:|---|\n")
	for _, input := range pkg.Inputs {
		status := "已解析"
		if !input.Parsed {
			status = "未解析：" + input.Error
		}
		b.WriteString(fmt.Sprintf("| %s | `%s` | %d | %d | %s |\n", escapeTable(input.File), input.SHA, input.Bytes, input.Lines, escapeTable(status)))
	}
	if len(pkg.Inputs) == 0 {
		b.WriteString("| （无） |  | 0 | 0 | 未收到输入 |\n")
	}
	b.WriteString("\n")

	b.WriteString("## 资产图：主机\n\n")
	for _, host := range pkg.Hosts {
		name := "（无主机名）"
		if len(host.Names) > 0 {
			name = strings.Join(host.Names, ", ")
		}
		b.WriteString(fmt.Sprintf("### %s\n\n- 名称：%s\n- 原始记录：%d 条\n\n", host.IP, escapeTable(name), len(host.SeenIn)))
	}
	if len(pkg.Hosts) == 0 {
		b.WriteString("（没有识别出的主机。）\n\n")
	}

	b.WriteString("## 证据队列：断言\n\n")
	for _, claim := range pkg.Claims {
		status := "未复核"
		for _, ruling := range pkg.Rulings {
			if ruling.ClaimID == claim.ID {
				status = "已复核"
				break
			}
		}
		if claim.Reviewed {
			status = "已复核"
		}
		b.WriteString(fmt.Sprintf("### %s · %s\n\n", claim.ID, claim.Statement))
		b.WriteString(fmt.Sprintf("- 机器确定性：%s\n- 复核状态：%s\n- 人工裁定：%s\n- 支持行数：%d\n\n", claim.Certainty, status, claimRulingText(pkg, claim.ID), len(claim.Support)))
		b.WriteString("| 来源 | 原始行 |\n|---|---|\n")
		for _, ref := range claim.Support {
			b.WriteString(fmt.Sprintf("| %s | `%s` |\n", sourceLabel(ref), escapeTable(rawForRef(lines, ref))))
		}
		b.WriteString("\n")
	}
	if len(pkg.Claims) == 0 {
		b.WriteString("（没有足够来源行生成断言。）\n\n")
	}

	b.WriteString("## 人工裁定\n\n")
	if len(pkg.Rulings) == 0 {
		b.WriteString("尚无带署名的人工裁定。\n\n")
	} else {
		b.WriteString("| 断言 | 选择 | 署名 | 时间 | 备注 |\n|---|---|---|---|---|\n")
		for _, ruling := range pkg.Rulings {
			b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s |\n", ruling.ClaimID, ruling.Choice, escapeTable(ruling.By), ruling.At, escapeTable(ruling.Note)))
		}
		b.WriteString("\n")
	}
	if packageHasRulingBook(pkg) {
		b.WriteString("静态裁定册：`report/rulings.html`（与本证据册同目录，逐条显示裁定 ID、理由与原始行证据）。\n\n")
	} else {
		b.WriteString("静态裁定册：旧版案件包无静态裁定册。\n\n")
	}

	b.WriteString("## 覆盖与未解析\n\n")
	b.WriteString("无记录不等于无风险；本首版只整理已有 nmap 文本，不执行网络复核。\n\n")
	if len(pkg.Gaps) > 0 {
		b.WriteString("### 范围缺口\n\n")
		for _, gap := range pkg.Gaps {
			b.WriteString(fmt.Sprintf("- %s\n", escapeTable(gap)))
		}
		b.WriteString("\n")
	}
	if len(pkg.Unparsed) == 0 {
		b.WriteString("- 未解析原始行：0\n")
	} else {
		b.WriteString(fmt.Sprintf("- 未解析原始行：%d\n", len(pkg.Unparsed)))
		for _, ref := range pkg.Unparsed {
			b.WriteString(fmt.Sprintf("  - %s：`%s`\n", sourceLabel(ref), escapeTable(rawForRef(lines, ref))))
		}
	}
	body := b.String()
	sum := sha256.Sum256([]byte(body))
	pkg.Seal = hex.EncodeToString(sum[:])
	b.WriteString(fmt.Sprintf("\n---\n\n**封印（SHA-256）：** `%s`\n", pkg.Seal))
	return b.String(), nil
}

func reviewedClaims(pkg *Package) int {
	count := 0
	for _, claim := range pkg.Claims {
		if claim.Reviewed || len(rulingFor(pkg, claim.ID)) > 0 {
			count++
		}
	}
	return count
}

func unresolvedConflicts(pkg *Package) int {
	count := 0
	for _, claim := range pkg.Claims {
		if claim.Certainty == CertaintyConflict && len(rulingFor(pkg, claim.ID)) == 0 {
			count++
		}
	}
	return count
}

// ViewOptions controls one deterministic terminal render. Page and page size
// are deliberately explicit so a pipe can request a bounded view without
// entering an interactive loop.
type ViewOptions struct {
	Section  string
	SelectID string
	Query    string
	Page     int
	PageSize int
	CursorID string
	// Width is the target terminal width for human-facing workspace rows.
	// Zero keeps the narrow-terminal default so piped and 80-column output
	// remain readable without a terminal dependency.
	Width int
}

// RenderSection preserves the original section API while routing all CLI
// views through the same case-context header and state vocabulary.
func RenderSection(pkg *Package, section, selectID string) (string, error) {
	return RenderWorkbench(pkg, ViewOptions{Section: section, SelectID: selectID})
}

// RenderWorkbench renders one of the four evidence workspaces. It is pure and
// local: the caller supplies a loaded package and receives text only.
func RenderWorkbench(pkg *Package, options ViewOptions) (string, error) {
	if pkg == nil {
		return "", fmt.Errorf("案件包为空")
	}
	if err := ValidateSection(options.Section); err != nil {
		return "", err
	}
	section := normalizeSection(options.Section)
	if section == "" {
		section = "dossier"
	}
	if options.Page < 1 {
		options.Page = 1
	}
	if options.PageSize < 1 {
		options.PageSize = 20
	}
	options.Width = normalizeTerminalWidth(options.Width)
	filtered := filterPackage(pkg, options.Query)
	var body string
	switch section {
	case "inbox":
		body = renderInbox(filtered, options)
	case "hosts":
		body = renderHosts(filtered, options)
	case "claims":
		body = renderClaims(filtered, options)
	case "dossier":
		body = renderDossierView(filtered, options.Query)
	default:
		return "", fmt.Errorf("未知工作区 %q（可用：收件箱、资产图、证据队列、交付包）", options.Section)
	}
	// Every text view is a terminal view. The exported Markdown remains
	// lossless because wrapping happens only on this in-memory presentation.
	view := wrapTerminalLines(renderWorkbenchHeader(pkg, filtered, section, options)+body, options.Width)
	return view, nil
}

func normalizeSection(section string) string {
	switch strings.ToLower(strings.TrimSpace(section)) {
	case "inbox", "收件箱":
		return "inbox"
	case "hosts", "assets", "资产图":
		return "hosts"
	case "claims", "queue", "证据队列":
		return "claims"
	case "dossier", "delivery", "交付包":
		return "dossier"
	default:
		return ""
	}
}

// ValidateSection rejects unknown workspaces before a caller performs any
// case-package write. An empty section keeps the historical dossier default.
func ValidateSection(section string) error {
	if strings.TrimSpace(section) == "" || normalizeSection(section) != "" {
		return nil
	}
	return fmt.Errorf("未知工作区 %q（可用：收件箱、资产图、证据队列、交付包）", section)
}

func renderWorkbenchHeader(original, filtered *Package, section string, options ViewOptions) string {
	state, stateDetail := packageState(filtered)
	pending := pendingClaimCount(filtered)
	var b strings.Builder
	b.WriteString("Kara / 案件包证据工作台\n")
	b.WriteString(fmt.Sprintf("案件状态：%s · %s\n", state, stateDetail))
	if strings.TrimSpace(options.Query) != "" {
		appendTerminalLine(&b, options.Width, fmt.Sprintf("筛选结果：材料 %d 份 · 主机 %d 台 · 待复核 %d 条（原案件 %d 份材料）", len(filtered.Inputs), len(filtered.Hosts), pending, len(original.Inputs)))
	} else if len(filtered.Inputs) == 0 {
		b.WriteString("案件材料：未收到\n")
	} else {
		b.WriteString(fmt.Sprintf("案件材料：%d 份 · 主机：%d 台 · 待复核：%d 条\n", len(filtered.Inputs), len(filtered.Hosts), pending))
	}
	b.WriteString("工作区：1 收件箱  2 资产图  3 证据队列  4 交付包\n")
	appendTerminalLine(&b, options.Width, "快捷键：j/k 移动 · Enter 查看原始行 · Tab 切换 · / 搜索 · q 退出（仅交互模式）")
	current := "当前工作区："
	switch section {
	case "inbox":
		current += "收件箱"
	case "hosts":
		current += "资产图"
	case "claims":
		current += "证据队列"
	case "dossier":
		current += "交付包"
	}
	if strings.TrimSpace(options.Query) != "" {
		current += fmt.Sprintf(" · 搜索：%s", strings.TrimSpace(options.Query))
	}
	appendTerminalLine(&b, options.Width, current)
	b.WriteString("────────────────────────────────────────\n")
	return b.String()
}

func normalizeTerminalWidth(width int) int {
	if width <= 0 {
		return 80
	}
	if width < 40 {
		return 40
	}
	if width > 240 {
		return 240
	}
	return width
}

func terminalRuneWidth(r rune) int {
	switch {
	case r >= 0x1100 && r <= 0x115F,
		r >= 0x2E80 && r <= 0xA4CF,
		r >= 0xAC00 && r <= 0xD7A3,
		r >= 0xF900 && r <= 0xFAFF,
		r >= 0xFE30 && r <= 0xFE6F,
		r >= 0xFF00 && r <= 0xFF60,
		r >= 0xFFE0 && r <= 0xFFE6:
		return 2
	default:
		return 1
	}
}

func terminalDisplayWidth(value string) int {
	width := 0
	for _, r := range value {
		width += terminalRuneWidth(r)
	}
	return width
}

func clipTerminal(value string, width int) string {
	if width <= 0 {
		return ""
	}
	if terminalDisplayWidth(value) <= width {
		return value
	}
	if width == 1 {
		return "…"
	}
	limit := width - 1
	used := 0
	var b strings.Builder
	for _, r := range value {
		runeWidth := terminalRuneWidth(r)
		if used+runeWidth > limit {
			break
		}
		b.WriteRune(r)
		used += runeWidth
	}
	b.WriteRune('…')
	return b.String()
}

func appendTerminalLine(b *strings.Builder, width int, line string) {
	b.WriteString(clipTerminal(line, width))
	b.WriteByte('\n')
}

// TerminalDisplayWidth returns the display width used by the terminal
// renderer. It is exported so the CLI can keep progress lines within the same
// width calculation without importing a terminal dependency.
func TerminalDisplayWidth(value string) int {
	return terminalDisplayWidth(value)
}

// ClipTerminal clips a single human-facing line and adds an ellipsis when the
// line does not fit. It is intentionally dependency-free and UTF-8 aware.
func ClipTerminal(value string, width int) string {
	return clipTerminal(value, width)
}

func takeTerminal(value string, width int) (string, string) {
	if width <= 0 {
		return "", value
	}
	used := 0
	for index, r := range value {
		runeWidth := terminalRuneWidth(r)
		if used+runeWidth > width {
			return value[:index], value[index:]
		}
		used += runeWidth
	}
	return value, ""
}

func wrapTerminalLines(value string, width int) string {
	width = normalizeTerminalWidth(width)
	var b strings.Builder
	for _, line := range strings.SplitAfter(value, "\n") {
		content := strings.TrimSuffix(line, "\n")
		newline := strings.HasSuffix(line, "\n")
		if content == "" {
			if newline {
				b.WriteByte('\n')
			}
			continue
		}
		first, rest := takeTerminal(content, width)
		b.WriteString(first)
		for rest != "" {
			prefix := "  ↳ "
			b.WriteByte('\n')
			b.WriteString(prefix)
			part, next := takeTerminal(rest, width-terminalDisplayWidth(prefix))
			if part == "" {
				// The normalized minimum width makes this unreachable today, but
				// avoid an infinite loop if the width policy changes later.
				part, next = rest, ""
			}
			b.WriteString(part)
			rest = next
		}
		if newline {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func packageState(pkg *Package) (string, string) {
	if len(pkg.Inputs) == 0 {
		return "空包", "没有本地输入，不能形成确认结论"
	}
	for _, input := range pkg.Inputs {
		if !input.Parsed {
			return "部分可读", "至少一份输入未能解析，原文件仍已保留"
		}
	}
	if len(pkg.Unparsed) > 0 || packageHasMissingRaw(pkg) {
		return "部分可读", "存在未解析行或缺失原始行，相关内容只能未复核"
	}
	return "可核对", "可见断言均保留原始行引用"
}

func packageHasMissingRaw(pkg *Package) bool {
	lines := lineByID(pkg)
	for _, claim := range pkg.Claims {
		if !claimHasRawEvidence(lines, claim) {
			return true
		}
	}
	return false
}

func pendingClaimCount(pkg *Package) int {
	lines := lineByID(pkg)
	count := 0
	for _, claim := range pkg.Claims {
		if !claimHasRawEvidence(lines, claim) || len(rulingFor(pkg, claim.ID)) == 0 {
			count++
		}
	}
	return count
}

func claimHasRawEvidence(lines map[string]RawLine, claim Claim) bool {
	if len(claim.Support) == 0 {
		return false
	}
	for _, ref := range claim.Support {
		line, ok := lines[ref.ID]
		if !ok || line.File != ref.File || line.Line != ref.Line {
			return false
		}
	}
	return true
}

func normalizeQuery(query string) string {
	return strings.ToLower(strings.TrimSpace(query))
}

func containsQuery(query string, values ...string) bool {
	query = normalizeQuery(query)
	if query == "" {
		return true
	}
	for _, value := range values {
		if strings.Contains(strings.ToLower(value), query) {
			return true
		}
	}
	return false
}

func pageBounds(total, page, pageSize int) (int, int, int) {
	if pageSize < 1 {
		pageSize = 20
	}
	if page < 1 {
		page = 1
	}
	pages := (total + pageSize - 1) / pageSize
	if pages == 0 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return start, end, pages
}

func pageLabel(page, pages int, count int) string {
	return fmt.Sprintf("（第 %d/%d 页，共 %d 条）\n", page, pages, count)
}

// filterPackage keeps only objects that can be reached from the query. Raw
// lines supporting selected claims are always retained, so filtering never
// creates a statement whose source disappeared from the view.
func filterPackage(pkg *Package, query string) *Package {
	if normalizeQuery(query) == "" {
		return pkg
	}
	q := normalizeQuery(query)
	out := *pkg
	out.Inputs = nil
	out.Lines = nil
	out.Unparsed = nil
	out.Hosts = nil
	out.Claims = nil
	out.Rulings = nil
	lineMap := lineByID(pkg)
	selectedLines := map[string]bool{}
	selectedHosts := map[string]bool{}
	selectedClaims := map[string]bool{}
	selectedInputs := map[string]bool{}
	for _, line := range pkg.Lines {
		if containsQuery(q, line.ID, line.File, fmt.Sprint(line.Line), line.Raw) {
			selectedLines[line.ID] = true
		}
	}
	for _, input := range pkg.Inputs {
		if containsQuery(q, input.File, input.StoredName, input.SourcePath, input.Error) {
			selectedInputs[input.StoredName] = true
		}
	}
	for _, host := range pkg.Hosts {
		if containsQuery(q, host.IP, strings.Join(host.Names, " ")) {
			selectedHosts[host.IP] = true
		}
		for _, ref := range host.SeenIn {
			if selectedLines[ref.ID] {
				selectedHosts[host.IP] = true
			}
		}
	}
	for _, claim := range pkg.Claims {
		if containsQuery(q, claim.ID, claim.HostIP, claim.Protocol, claim.Statement, claim.Certainty) || selectedHosts[claim.HostIP] {
			selectedClaims[claim.ID] = true
		}
		for _, ref := range claim.Support {
			if selectedLines[ref.ID] || selectedInputs[ref.File] {
				selectedClaims[claim.ID] = true
			}
		}
		for _, ruling := range rulingFor(pkg, claim.ID) {
			for _, ref := range ruling.Evidence {
				if selectedLines[ref.ID] || selectedInputs[ref.File] {
					selectedClaims[claim.ID] = true
				}
			}
		}
	}
	for _, claim := range pkg.Claims {
		if !selectedClaims[claim.ID] {
			continue
		}
		out.Claims = append(out.Claims, claim)
		selectedHosts[claim.HostIP] = true
		for _, ref := range claim.Support {
			selectedLines[ref.ID] = true
			selectedInputs[ref.File] = true
		}
	}
	// A ruling is evidence too: lines it cites belong to the closure of the
	// selected claim, otherwise a filtered view would show a ruling whose
	// raw line disappeared.
	for _, ruling := range pkg.Rulings {
		if !selectedClaims[ruling.ClaimID] {
			continue
		}
		for _, ref := range ruling.Evidence {
			selectedLines[ref.ID] = true
			selectedInputs[ref.File] = true
		}
	}
	for _, line := range pkg.Lines {
		if selectedLines[line.ID] {
			out.Lines = append(out.Lines, line)
		}
	}
	for _, input := range pkg.Inputs {
		if selectedInputs[input.StoredName] {
			out.Inputs = append(out.Inputs, input)
		}
	}
	for _, host := range pkg.Hosts {
		if selectedHosts[host.IP] {
			out.Hosts = append(out.Hosts, host)
		}
	}
	for _, ref := range pkg.Unparsed {
		if selectedLines[ref.ID] {
			out.Unparsed = append(out.Unparsed, ref)
		}
	}
	for _, ruling := range pkg.Rulings {
		if selectedClaims[ruling.ClaimID] {
			out.Rulings = append(out.Rulings, ruling)
		}
	}
	_ = lineMap // retained for clarity: source closure is based on immutable IDs.
	return &out
}

func renderDossierView(pkg *Package, query string) string {
	md, err := RenderDossier(pkg)
	if err != nil {
		return "交付包暂不可渲染：" + err.Error() + "\n"
	}
	if strings.TrimSpace(query) == "" {
		return md
	}
	return fmt.Sprintf("当前搜索仅保留可关联材料：%s\n\n%s", strings.TrimSpace(query), md)
}

func renderInbox(pkg *Package, options ViewOptions) string {
	selectID := options.SelectID
	var b strings.Builder
	b.WriteString("收件箱：输入文件按原名保留，只读不改写。\n")
	start, end, pages := pageBounds(len(pkg.Inputs), options.Page, options.PageSize)
	b.WriteString(pageLabel(options.Page, pages, len(pkg.Inputs)))
	for _, input := range pkg.Inputs[start:end] {
		status := "已解析"
		if !input.Parsed {
			status = "未解析"
		}
		b.WriteString(fmt.Sprintf("- %s  %s  %d 字节  %d 行  sha:%s\n", input.File, status, input.Bytes, input.Lines, shortDigest(input.SHA)))
		if selectID != "" && (selectID == input.File || selectID == input.StoredName) {
			b.WriteString(fmt.Sprintf("  来源路径：%s\n  归档文件：%s\n", redactText(input.SourcePath), input.File))
			for _, line := range pkg.Lines {
				if line.File == input.StoredName {
					b.WriteString(fmt.Sprintf("  %04d | %s\n", line.Line, redactText(line.Raw)))
				}
			}
		}
	}
	if len(pkg.Inputs) == 0 {
		b.WriteString("（没有输入）\n")
	}
	return b.String()
}

func renderHosts(pkg *Package, options ViewOptions) string {
	selectID := options.SelectID
	var b strings.Builder
	b.WriteString("资产图：同一 IP 的多份原始记录聚合显示。\n")
	start, end, pages := pageBounds(len(pkg.Hosts), options.Page, options.PageSize)
	b.WriteString(pageLabel(options.Page, pages, len(pkg.Hosts)))
	lines := lineByID(pkg)
	for _, host := range pkg.Hosts[start:end] {
		name := "未解析"
		if len(host.Names) > 0 {
			name = strings.Join(host.Names, "、")
		}
		b.WriteString(fmt.Sprintf("- %s  名称：%s  原始记录：%d 条\n", host.IP, name, len(host.SeenIn)))
		if selectID == host.IP {
			for _, ref := range host.SeenIn {
				b.WriteString(fmt.Sprintf("  %s | %s\n", sourceLabel(ref), redactText(rawForRef(lines, ref))))
			}
		}
	}
	if len(pkg.Hosts) == 0 {
		b.WriteString("（没有识别出的主机）\n")
	}
	return b.String()
}

func renderClaims(pkg *Package, options ViewOptions) string {
	selectID := options.SelectID
	var b strings.Builder
	b.WriteString("证据队列：机器结论与人工裁定分开；未复核不等于不存在。\n")
	start, end, pages := pageBounds(len(pkg.Claims), options.Page, options.PageSize)
	b.WriteString(pageLabel(options.Page, pages, len(pkg.Claims)))
	lines := lineByID(pkg)
	for _, claim := range pkg.Claims[start:end] {
		status := claimStatus(pkg, claim)
		certainty := claim.Certainty
		if !claimHasRawEvidence(lines, claim) {
			status = "未复核"
			certainty = "证据不足"
		}
		evidenceStatus := claim.Status
		if strings.TrimSpace(evidenceStatus) == "" {
			evidenceStatus = StatusUnreviewed
		}
		if !claimHasRawEvidence(lines, claim) {
			evidenceStatus = StatusUnreviewed
		}
		b.WriteString(fmt.Sprintf("- %-10s [证据:%s] [复核:%s] [机器:%s] %s\n", claim.ID, evidenceStatus, status, certainty, redactText(claim.Statement)))
		if len(claim.Support) == 0 {
			b.WriteString("  引用：未复核（原始行未载入）\n")
		} else {
			refs := make([]string, 0, len(claim.Support))
			for _, ref := range claim.Support {
				refs = append(refs, sourceLabel(ref))
			}
			b.WriteString(fmt.Sprintf("  引用：%s\n", strings.Join(refs, "；")))
		}
		if selectID == claim.ID {
			b.WriteString("  原始记录：\n")
			if len(claim.Support) == 0 {
				b.WriteString("  - （原始行未载入；未复核）\n")
			}
			for _, ref := range claim.Support {
				b.WriteString(fmt.Sprintf("  - %s | %s\n", sourceLabel(ref), redactText(rawForRef(lines, ref))))
			}
			b.WriteString(fmt.Sprintf("  证据状态：%s\n  复核状态：%s\n  人工裁定：%s\n", evidenceStatus, status, redactText(claimRulingText(pkg, claim.ID))))
		}
	}
	if len(pkg.Claims) == 0 {
		b.WriteString("（没有断言）\n")
	}
	return b.String()
}

func claimStatus(pkg *Package, claim Claim) string {
	if len(rulingFor(pkg, claim.ID)) > 0 || claim.Reviewed {
		return "已复核"
	}
	return "未复核"
}

// FilterPackage keeps only records reachable from a case query, including the
// raw lines that support selected claims. It is exported for CLI renderers.
func FilterPackage(pkg *Package, query string) *Package {
	return filterPackage(pkg, query)
}

// RedactText removes credential values before a result is shown to a user or
// emitted to a machine-readable renderer.
func RedactText(value string) string {
	return redactText(value)
}

var redactionKeys = []string{
	"proxy-authorization", "authorization", "set-cookie", "x-api-key", "api-key",
	"cookie", "password", "credential", "passwd", "token", "secret",
}

func redactText(value string) string {
	var b strings.Builder
	position := 0
	for position < len(value) {
		field, ok := nextCredentialField(value, position)
		if !ok {
			b.WriteString(value[position:])
			break
		}
		b.WriteString(value[position:field.valueStart])
		valueEnd, delimiter := credentialValueEnd(value, field.valueStart)
		b.WriteString("[REDACTED]")
		if delimiter >= 0 && valueEnd == delimiter {
			b.WriteByte(value[delimiter])
			position = delimiter + 1
			continue
		}
		if delimiter >= 0 {
			// For a following credential field, preserve the separator gap and
			// resume at that field. The current field's nextStart is its own
			// key offset, not the next field's offset.
			b.WriteString(value[valueEnd:delimiter])
			position = delimiter
			continue
		}
		break
	}
	return b.String()
}

type credentialField struct {
	valueStart int
	nextStart  int
}

func nextCredentialField(value string, from int) (credentialField, bool) {
	lower := strings.ToLower(value)
	for start := from; start < len(value); start++ {
		for _, key := range redactionKeys {
			if start+len(key) > len(value) || lower[start:start+len(key)] != key {
				continue
			}
			if start > 0 && isCredentialKeyChar(value[start-1]) {
				continue
			}
			end := start + len(key)
			for end < len(value) && (value[end] == ' ' || value[end] == '	') {
				end++
			}
			if end >= len(value) || (value[end] != ':' && value[end] != '=') {
				continue
			}
			end++
			for end < len(value) && (value[end] == ' ' || value[end] == '	') {
				end++
			}
			return credentialField{valueStart: end, nextStart: start}, true
		}
	}
	return credentialField{}, false
}

func isCredentialKeyChar(value byte) bool {
	return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
		(value >= '0' && value <= '9') || value == '_' || value == '-'
}

func credentialValueEnd(value string, from int) (int, int) {
	for i := from; i < len(value); i++ {
		if value[i] == ';' || value[i] == ',' {
			return i, i
		}
	}
	if next, ok := nextCredentialField(value, from); ok {
		gap := next.nextStart
		for gap > from && (value[gap-1] == ' ' || value[gap-1] == '	') {
			gap--
		}
		return gap, next.nextStart
	}
	return len(value), -1
}

// MarshalManifest returns a stable, indented JSON representation for the case
// directory. It is exported so the CLI and tests use the same serialization.
func MarshalManifest(pkg *Package) ([]byte, error) {
	return json.MarshalIndent(pkg, "", "  ")
}

func sortStrings(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}
