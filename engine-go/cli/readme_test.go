// readme_test.go —— README 子命令表与 CLI 注册表的双向对账。
//
// 为什么要有这条测试：engine-go 的 README 曾经整篇停留在旧产品名时代，
// 子命令、构建入口、行号引用全对不上，评审只能靠人肉发现。人肉会漏。
// 这里把「文档承诺」变成可执行断言：README 的表里写了代码不认识的名字 → 红；
// 代码注册了 README 没写的名字 → 也红。两边必须一一对上。
package cli

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// 表格第一列里第一段反引号包裹的内容，例如 `all -t <target>`。
var readmeBacktick = regexp.MustCompile("`([^`]+)`")

// readmeSubcommands 从 ../README.md 的「子命令对照」表抠出子命令名。
//
// 只认第一个反引号里的第一个词，所以列宽、对齐、空格怎么变都不影响；
// 但表里真出现了没有反引号的数据行，直接判失败——宁可红，也不静默跳过。
func readmeSubcommands(t *testing.T) []string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("..", "README.md"))
	if err != nil {
		t.Fatalf("读 README 失败: %v", err)
	}

	var names []string
	seen := map[string]bool{}
	inSection := false
	sawSection := false

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// 找「## 子命令…」这一节；遇到下一个二级标题就收工。
		if strings.HasPrefix(line, "## ") {
			if inSection {
				break
			}
			if strings.Contains(line, "子命令") {
				inSection = true
				sawSection = true
			}
			continue
		}
		if !inSection || !strings.HasPrefix(line, "|") {
			continue
		}

		cells := splitTableRow(line)
		if len(cells) < 2 {
			continue
		}
		first := strings.TrimSpace(cells[1])

		// 表头与分隔行跳过。
		if first == "" || strings.Contains(first, "子命令") || isTableSeparator(first) {
			continue
		}

		m := readmeBacktick.FindStringSubmatch(first)
		if m == nil {
			t.Fatalf("README 子命令表有一行没有反引号子命令名: %q", line)
		}
		fields := strings.Fields(strings.TrimSpace(m[1]))
		if len(fields) == 0 {
			t.Fatalf("README 子命令表有一行反引号内容为空: %q", line)
		}
		name := strings.Trim(fields[0], "`.,，。")
		if name == "" {
			t.Fatalf("README 子命令表解析出空名字: %q", line)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("扫描 README 失败: %v", err)
	}
	if !sawSection {
		t.Fatalf("README 里找不到「## 子命令…」小节，无法对账")
	}
	if len(names) == 0 {
		t.Fatalf("README 子命令表解析出 0 个名字——解析器没抓到内容，不能当通过")
	}
	sort.Strings(names)
	return names
}

// splitTableRow 按未转义的 | 切分表格行，返回的 cells[0] 是行首空串。
func splitTableRow(line string) []string {
	const guard = "\x00"
	line = strings.ReplaceAll(line, `\|`, guard)
	cells := strings.Split(line, "|")
	for i := range cells {
		cells[i] = strings.ReplaceAll(cells[i], guard, "|")
	}
	return cells
}

// isTableSeparator 判断 |---|---| 这种分隔行。
func isTableSeparator(cell string) bool {
	cell = strings.TrimSpace(cell)
	if cell == "" {
		return false
	}
	for _, r := range cell {
		if r != '-' && r != ':' && r != ' ' {
			return false
		}
	}
	return true
}

func TestReadmeSubcommandTableMatchesRegistry(t *testing.T) {
	fromReadme := readmeSubcommands(t)

	fromCode := make([]string, 0, len(knownCmds))
	for name := range knownCmds {
		fromCode = append(fromCode, name)
	}
	sort.Strings(fromCode)

	if len(fromReadme) != len(fromCode) {
		t.Fatalf("子命令数量不一致：README %d 个，注册表 %d 个\nREADME: %v\n代码:  %v",
			len(fromReadme), len(fromCode), fromReadme, fromCode)
	}

	inReadme := make(map[string]bool, len(fromReadme))
	for _, n := range fromReadme {
		inReadme[n] = true
	}

	var onlyReadme, onlyCode []string
	for _, n := range fromReadme {
		if !knownCmds[n] {
			onlyReadme = append(onlyReadme, n)
		}
	}
	for _, n := range fromCode {
		if !inReadme[n] {
			onlyCode = append(onlyCode, n)
		}
	}
	if len(onlyReadme) > 0 || len(onlyCode) > 0 {
		t.Fatalf("README 与 knownCmds 对不上\nREADME 有、代码没有: %v\n代码有、README 没写: %v",
			onlyReadme, onlyCode)
	}
}
