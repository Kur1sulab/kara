package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Kur1sulab/kara/engine-go/bench"
)

// dispatchBench handles the local evidence workbench. It only reads local
// paths and writes a local case directory; no HTTP or network package is used.
func dispatchBench(args []string) int {
	fs := newFlagSet()
	var inbox stringListFlag
	fs.Var(&inbox, "inbox", "nmap txt 文件或目录（可重复）")
	caseDir := fs.String("case", "", "案件目录（默认 ./kara-case）")
	section := fs.String("section", "dossier", "工作区：inbox|hosts|claims|dossier")
	selectID := fs.String("select", "", "展开文件名、主机 IP 或断言 ID")
	export := fs.String("export", "", "导出证据册 Markdown 路径（默认案件目录/report/evidence.md）")
	claimID := fs.String("claim", "", "为断言写入人工裁定（与 --choice、--by 配合）")
	choice := fs.String("choice", "", "采信左|采信右|存疑")
	by := fs.String("by", "", "人工裁定署名")
	at := fs.String("at", "", "人工裁定时间（RFC3339；空=本机时间）")
	note := fs.String("note", "", "人工裁定备注")
	usage := "bench [--inbox file|dir] [--case dir] [--section inbox|hosts|claims|dossier] [--select id] [--export path] [--claim id --choice ... --by ...]"
	if c := parseOrUsage(fs, args, "bench", usage); c != -1 {
		return c
	}

	dir := strings.TrimSpace(*caseDir)
	if dir == "" {
		dir = "kara-case"
	}
	var pkg *bench.Package
	var err error
	if len(inbox) > 0 {
		paths, pathErr := collectBenchInputs(inbox)
		if pathErr != nil {
			fmt.Printf("[!] bench 输入失败: %v\n", pathErr)
			return 2
		}
		pkg, err = bench.Import(paths)
		if err != nil {
			fmt.Printf("[!] bench 导入失败: %v\n", err)
			return 1
		}
	} else {
		pkg, err = bench.LoadCase(dir)
		if err != nil {
			fmt.Printf("[!] bench 读取案件失败: %v\n", err)
			return 1
		}
	}

	if strings.TrimSpace(*claimID) != "" || strings.TrimSpace(*choice) != "" || strings.TrimSpace(*by) != "" {
		if strings.TrimSpace(*claimID) == "" || strings.TrimSpace(*choice) == "" || strings.TrimSpace(*by) == "" {
			fmt.Println("[!] 裁定需要 --claim、--choice、--by")
			return 2
		}
		if err := bench.AddRuling(pkg, bench.Ruling{ClaimID: *claimID, Choice: *choice, By: *by, At: *at, Note: *note}); err != nil {
			fmt.Printf("[!] 写入裁定失败: %v\n", err)
			return 2
		}
		fmt.Printf("[+] 裁定已记录：%s（署名：%s）\n", *claimID, *by)
	}

	md, err := bench.RenderDossier(pkg)
	if err != nil {
		fmt.Printf("[!] 渲染证据册失败: %v\n", err)
		return 1
	}
	if err := bench.WriteCase(dir, pkg, md); err != nil {
		fmt.Printf("[!] 写入案件包失败: %v\n", err)
		return 1
	}

	if strings.TrimSpace(*export) != "" {
		if err := os.MkdirAll(filepath.Dir(*export), 0o755); err != nil {
			fmt.Printf("[!] 创建导出目录失败: %v\n", err)
			return 1
		}
		if err := os.WriteFile(*export, []byte(md), 0o644); err != nil {
			fmt.Printf("[!] 写导出文件失败: %v\n", err)
			return 1
		}
		fmt.Printf("[+] 证据册已导出：%s\n", *export)
	}

	view, err := bench.RenderSection(pkg, *section, *selectID)
	if err != nil {
		fmt.Printf("[!] 渲染工作区失败: %v\n", err)
		return 2
	}
	fmt.Print(view)
	if *section != "dossier" {
		fmt.Printf("\n[+] 证据册：%s\n", filepath.Join(dir, "report", "evidence.md"))
	}
	return 0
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
