package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kur1sulab/kara/engine-go/bench"
)

func isInteractiveTerminal() bool {
	info, err := os.Stderr.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func formatElapsed(elapsed time.Duration) string {
	if elapsed < 0 {
		elapsed = 0
	}
	return fmt.Sprintf("%.3fs", elapsed.Seconds())
}

func terminalColumns() int {
	if columns, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS"))); err == nil && columns >= 40 {
		if columns > 240 {
			return 240
		}
		return columns
	}
	return 80
}

func benchProgressLine(event bench.ProgressEvent, width int) string {
	prefix := fmt.Sprintf("[%s] %s %d/%d · ", event.At.Format("15:04:05"), event.Stage, event.Current, event.Total)
	suffix := fmt.Sprintf(" · 已用时 %s", formatElapsed(event.Elapsed))
	available := width - bench.TerminalDisplayWidth(prefix) - bench.TerminalDisplayWidth(suffix)
	if available < 1 {
		available = 1
	}
	return prefix + bench.ClipTerminal(event.Detail, available) + suffix
}

func writeBenchProgress(event bench.ProgressEvent, out *strings.Builder) {
	out.WriteString(benchProgressLine(event, terminalColumns()))
	out.WriteByte('\n')
}

func writeBenchStartProgress(started time.Time, total int, out *strings.Builder) {
	line := fmt.Sprintf("[%s] 准备导入 %d 份本地材料 · 已用时 %s",
		started.Format("15:04:05"), total, formatElapsed(time.Since(started)))
	out.WriteString(bench.ClipTerminal(line, terminalColumns()))
	out.WriteByte('\n')
}

func writeBenchProgressToStderr(event bench.ProgressEvent) {
	var line strings.Builder
	writeBenchProgress(event, &line)
	fmt.Fprint(os.Stderr, line.String())
}

func writeBenchStartProgressToStderr(started time.Time, total int) {
	var line strings.Builder
	writeBenchStartProgress(started, total, &line)
	fmt.Fprint(os.Stderr, line.String())
}

// dispatchBench handles the local evidence workbench. Viewing an existing case
// verifies it without rewriting the archive; only imports and rulings persist it.
func dispatchBench(args []string) int {
	fs := newFlagSet()
	var inbox stringListFlag
	fs.Var(&inbox, "inbox", "nmap txt 文件或目录（可重复）")
	caseDir := fs.String("case", "", "案件目录（默认 ./kara-case）")
	section := fs.String("section", "dossier", "工作区：inbox|hosts|claims|dossier")
	selectID := fs.String("select", "", "展开文件名、主机 IP 或断言 ID")
	query := fs.String("query", "", "按文件、主机、断言或原始行筛选")
	format := fs.String("format", "text", "结果格式：text|json")
	export := fs.String("export", "", "导出证据册 Markdown 路径（默认案件目录/report/evidence.md）")
	claimID := fs.String("claim", "", "为断言写入人工裁定（与 --choice、--by 配合）")
	choice := fs.String("choice", "", "采信左|采信右|存疑")
	by := fs.String("by", "", "人工裁定署名")
	at := fs.String("at", "", "人工裁定时间（RFC3339；空=本机时间）")
	note := fs.String("note", "", "人工裁定备注")
	reason := fs.String("reason", "", "人工裁定理由")
	rulingID := fs.String("id", "", "人工裁定 ID（空=自动生成 ruling-<断言>-<序号>）")
	var evidence stringListFlag
	fs.Var(&evidence, "evidence", "裁定证据引用：原始行 ID 或 文件:行号（可重复）")
	usage := "bench [--inbox file|dir] [--case dir] [--section inbox|hosts|claims|dossier] [--select id] [--query text] [--format text|json] [--export path] [--claim id --choice ... --by ... [--id id] [--reason text] [--evidence raw-id|file:no]]"
	if c := parseOrUsage(fs, args, "bench", usage); c != -1 {
		return c
	}
	machine := strings.EqualFold(strings.TrimSpace(*format), "json")
	if !machine && !strings.EqualFold(strings.TrimSpace(*format), "text") {
		fmt.Printf("[!] 不支持的结果格式：%s\n", *format)
		return 2
	}

	dir := strings.TrimSpace(*caseDir)
	if dir == "" {
		dir = "kara-case"
	}
	var pkg *bench.Package
	var err error
	started := time.Now()
	progress := func(event bench.ProgressEvent) {
		if machine || !isInteractiveTerminal() {
			return
		}
		writeBenchProgressToStderr(event)
	}
	if len(inbox) > 0 {
		paths, pathErr := collectBenchInputs(inbox)
		if pathErr != nil {
			if machine {
				printBenchJSONError("import", pathErr)
				return 2
			}
			fmt.Printf("[!] bench 输入失败: %v\n", pathErr)
			return 2
		}
		if !machine && isInteractiveTerminal() {
			writeBenchStartProgressToStderr(started, len(paths))
		}
		if !machine && isInteractiveTerminal() {
			progress = writeBenchProgressToStderr
		}
		pkg, err = bench.ImportWithProgress(paths, progress)
		if err != nil {
			if machine {
				printBenchJSONError("import", err)
				return 1
			}
			fmt.Printf("[!] bench 导入失败: %v\n", err)
			return 1
		}
	} else {
		pkg, err = bench.LoadCase(dir)
		if err != nil {
			if machine {
				printBenchJSONError("load", err)
				return 1
			}
			fmt.Printf("[!] bench 读取案件失败: %v\n", err)
			return 1
		}
	}

	recordRuling := strings.TrimSpace(*claimID) != "" || strings.TrimSpace(*choice) != "" ||
		strings.TrimSpace(*by) != "" || strings.TrimSpace(*rulingID) != "" ||
		strings.TrimSpace(*reason) != "" || len(evidence) > 0
	if recordRuling {
		if strings.TrimSpace(*claimID) == "" || strings.TrimSpace(*choice) == "" || strings.TrimSpace(*by) == "" {
			if machine {
				printBenchJSONError("ruling", fmt.Errorf("裁定需要 --claim、--choice、--by"))
				return 2
			}
			fmt.Println("[!] 裁定需要 --claim、--choice、--by")
			return 2
		}
		refs, refErr := bench.ResolveEvidenceRefs(pkg, evidence)
		if refErr != nil {
			if machine {
				printBenchJSONError("ruling", refErr)
				return 2
			}
			fmt.Printf("[!] 写入裁定失败: %v\n", refErr)
			return 2
		}
		if err := bench.AddRuling(pkg, bench.Ruling{
			ID: *rulingID, ClaimID: *claimID, Choice: *choice, By: *by, At: *at,
			Reason: *reason, Evidence: refs, Note: *note,
		}); err != nil {
			if machine {
				printBenchJSONError("ruling", err)
				return 2
			}
			fmt.Printf("[!] 写入裁定失败: %v\n", err)
			return 2
		}
		if !machine {
			recorded := *claimID
			if len(pkg.Rulings) > 0 && pkg.Rulings[len(pkg.Rulings)-1].ID != "" {
				recorded += " → " + pkg.Rulings[len(pkg.Rulings)-1].ID
			}
			fmt.Printf("[+] 裁定已记录：%s（署名：%s）\n", recorded, *by)
		}
	}
	if err := bench.ValidateSection(*section); err != nil {
		if machine {
			printBenchJSONError("render", err)
			return 2
		}
		fmt.Printf("[!] 渲染工作区失败: %v\n", err)
		return 2
	}

	willWrite := len(inbox) > 0 || recordRuling
	if willWrite {
		// WriteCase seals the static ruling book and stamps the current
		// manifest version; render the dossier against that version so its
		// ruling-book pointer matches what the case will hold.
		pkg.Version = bench.PackageVersion
	}
	md, err := bench.RenderDossier(pkg)
	if err != nil {
		if machine {
			printBenchJSONError("render", err)
			return 1
		}
		fmt.Printf("[!] 渲染证据册失败: %v\n", err)
		return 1
	}
	if willWrite {
		if err := bench.WriteCase(dir, pkg, md); err != nil {
			if machine {
				printBenchJSONError("write", err)
				return 1
			}
			fmt.Printf("[!] 写入案件包失败: %v\n", err)
			return 1
		}
	}

	if strings.TrimSpace(*export) != "" {
		if err := writeBenchExport(dir, *export, pkg, md); err != nil {
			if machine {
				printBenchJSONError("export", err)
				return 1
			}
			fmt.Printf("[!] 写导出文件失败: %v\n", err)
			return 1
		}
		if !machine {
			fmt.Printf("[+] 证据册已导出：%s\n", *export)
		}
	}

	if machine {
		if err := printBenchJSON(pkg, bench.ViewOptions{Section: *section, SelectID: *selectID, Query: *query}, dir, *export); err != nil {
			printBenchJSONError("render", err)
			return 1
		}
		return 0
	}

	view, err := bench.RenderWorkbench(pkg, bench.ViewOptions{
		Section:  *section,
		SelectID: *selectID,
		Query:    *query,
		Width:    terminalColumns(),
	})
	if err != nil {
		fmt.Printf("[!] 渲染工作区失败: %v\n", err)
		return 2
	}
	fmt.Print(view)
	if *section != "dossier" {
		fmt.Printf("\n[+] 证据册：%s\n", filepath.Join(dir, "report", "evidence.md"))
	}
	// Legacy cases have no ruling book on disk; never point at a missing file.
	bookPath := filepath.Join(dir, "report", "rulings.html")
	if info, statErr := os.Stat(bookPath); statErr == nil && info.Mode().IsRegular() {
		fmt.Printf("[+] 裁定册：%s\n", bookPath)
	}
	return 0
}

func writeBenchExport(dir, path string, pkg *bench.Package, dossier string) error {
	if destination, err := os.Stat(path); err == nil {
		archived, err := os.Stat(filepath.Join(dir, "report", "evidence.md"))
		if err == nil && os.SameFile(destination, archived) {
			// Updating the archived report must update its digest, too.
			_, err := bench.ExportDossier(dir, pkg)
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("创建导出目录失败: %w", err)
	}
	return os.WriteFile(path, []byte(dossier), 0o644)
}

func collectBenchInputs(values []string) ([]string, error) {
	var paths []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		info, err := os.Stat(value)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			paths = append(paths, value)
			continue
		}
		entries, err := os.ReadDir(value)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".txt") {
				continue
			}
			paths = append(paths, filepath.Join(value, entry.Name()))
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("没有找到 nmap txt 文件")
	}
	sort.Strings(paths)
	return paths, nil
}

// Keep bench command self-contained and explicitly local: it does not use
// net/http, net, or any remote service.
