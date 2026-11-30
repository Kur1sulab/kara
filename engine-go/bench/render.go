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
	if line, ok := lines[ref.ID]; ok {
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
	b.WriteString("- 机器结论与人工裁定分开保存；未复核不等于不存在。\n\n")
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

	b.WriteString("## 覆盖与未解析\n\n")
	b.WriteString("无记录不等于无风险；本首版只整理已有 nmap 文本，不执行网络复核。\n\n")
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

// RenderSection prints one of the four terminal workspaces. selectID expands
// one item and shows its source lines; no full-screen UI or persistent process
// is needed.
func RenderSection(pkg *Package, section, selectID string) (string, error) {
	if pkg == nil {
		return "", fmt.Errorf("案件包为空")
	}
	section = strings.ToLower(strings.TrimSpace(section))
	if section == "" {
		section = "dossier"
	}
	switch section {
	case "inbox":
		return renderInbox(pkg, selectID), nil
	case "hosts":
		return renderHosts(pkg, selectID), nil
	case "claims":
		return renderClaims(pkg, selectID), nil
	case "dossier":
		md, err := RenderDossier(pkg)
		if err != nil {
			return "", err
		}
		return md, nil
	default:
		return "", fmt.Errorf("未知工作区 %q（可用：inbox、hosts、claims、dossier）", section)
	}
}

func renderInbox(pkg *Package, selectID string) string {
	var b strings.Builder
	b.WriteString("Kara / 收件箱\n输入文件按原名保留，只读不改写。\n\n")
	for _, input := range pkg.Inputs {
		status := "已解析"
		if !input.Parsed {
			status = "未解析"
		}
		b.WriteString(fmt.Sprintf("- %s  %s  %d bytes  %d lines  sha:%s\n", input.File, status, input.Bytes, input.Lines, shortDigest(input.SHA)))
		if selectID != "" && (selectID == input.File || selectID == input.StoredName) {
			b.WriteString(fmt.Sprintf("  source: %s\n  原文件: %s\n", input.SourcePath, input.File))
			for _, line := range pkg.Lines {
				if line.File == input.StoredName {
					b.WriteString(fmt.Sprintf("  %04d | %s\n", line.Line, line.Raw))
				}
			}
		}
	}
	if len(pkg.Inputs) == 0 {
		b.WriteString("（没有输入）\n")
	}
	return b.String()
}

func renderHosts(pkg *Package, selectID string) string {
	var b strings.Builder
	b.WriteString("Kara / 资产图\n同一 IP 的多份原始记录聚合显示。\n\n")
	lines := lineByID(pkg)
	for _, host := range pkg.Hosts {
		name := "-"
		if len(host.Names) > 0 {
			name = strings.Join(host.Names, ",")
		}
		b.WriteString(fmt.Sprintf("- %s  names:%s  records:%d\n", host.IP, name, len(host.SeenIn)))
		if selectID == host.IP {
			for _, ref := range host.SeenIn {
				b.WriteString(fmt.Sprintf("  %s | %s\n", sourceLabel(ref), rawForRef(lines, ref)))
			}
		}
	}
	if len(pkg.Hosts) == 0 {
		b.WriteString("（没有识别出的主机）\n")
	}
	return b.String()
}

func renderClaims(pkg *Package, selectID string) string {
	var b strings.Builder
	b.WriteString("Kara / 证据队列\n机器结论与人工裁定分开；未复核不等于不存在。\n\n")
	lines := lineByID(pkg)
	for _, claim := range pkg.Claims {
		status := "未复核"
		if claim.Reviewed || len(rulingFor(pkg, claim.ID)) > 0 {
			status = "已复核"
		}
		b.WriteString(fmt.Sprintf("- %-10s [%s] [%s] %s\n", claim.ID, status, claim.Certainty, claim.Statement))
		if selectID == claim.ID {
			for _, ref := range claim.Support {
				b.WriteString(fmt.Sprintf("  %s | %s\n", sourceLabel(ref), rawForRef(lines, ref)))
			}
			b.WriteString(fmt.Sprintf("  人工裁定：%s\n", claimRulingText(pkg, claim.ID)))
		}
	}
	if len(pkg.Claims) == 0 {
		b.WriteString("（没有断言）\n")
	}
	return b.String()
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
