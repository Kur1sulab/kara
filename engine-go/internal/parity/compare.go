package parity

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// Compare 比较两条 JSONL 流。对象键序不重要，但记录顺序与数组顺序重要。
// 报错必须点名：哪一条、哪个字段——差异不允许悄悄变成绿。
func Compare(want, got []byte) error {
	a, err := decodeJSONL(want)
	if err != nil {
		return fmt.Errorf("golden: %w", err)
	}
	b, err := decodeJSONL(got)
	if err != nil {
		return fmt.Errorf("actual: %w", err)
	}
	if len(a) != len(b) {
		return countError(a, b)
	}
	for i := range a {
		if path := diffPath(a[i], b[i], "$"); path != "" {
			return fmt.Errorf("record %d %s field %s differs: want %s, got %s",
				i, labelOf(a[i]), path, render(leaf(a[i], path)), render(leaf(b[i], path)))
		}
	}
	return nil
}

// countError 点名缺失/多出的那一条：只报「数量不对」等于让人自己去翻 14 行。
func countError(want, got []any) error {
	if len(got) < len(want) {
		if i := firstMissing(want, got); i >= 0 {
			return fmt.Errorf("record count: want %d, got %d; missing record %d %s",
				len(want), len(got), i, labelOf(want[i]))
		}
		return fmt.Errorf("record count: want %d, got %d; first missing record %d", len(want), len(got), len(got))
	}
	extra := len(want)
	return fmt.Errorf("record count: want %d, got %d; extra record %d %s",
		len(want), len(got), extra, labelOf(got[extra]))
}

// firstMissing 按「记录身份」找第一条在 actual 里找不到对位的 golden 记录，
// 这样删中间一条也能准确点名，而不是笼统说「少了一条」。
func firstMissing(want, got []any) int {
	pool := make(map[string]int, len(got))
	for _, v := range got {
		pool[labelOf(v)]++
	}
	for i, v := range want {
		lbl := labelOf(v)
		if lbl == "" { // 没有身份字段的记录退回位置比对
			if i >= len(got) {
				return i
			}
			continue
		}
		if pool[lbl] == 0 {
			return i
		}
		pool[lbl]--
	}
	return -1
}

// labelOf 给记录取一个人读的身份：优先 scenario+stream（矩阵样本），
// 其次 sample+line（原始 stdout 样本）。空串表示这份 golden 没有身份字段。
func labelOf(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	var parts []string
	for _, k := range []string{"scenario", "sample", "stream"} {
		if s, ok := m[k].(string); ok && s != "" {
			parts = append(parts, k+"="+s)
		}
	}
	if n, ok := m["line"].(float64); ok {
		parts = append(parts, "line="+strconv.Itoa(int(n)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, " ") + ")"
}

// leaf 按 "$.a.b[2].c" 取到差异所在的叶子值，避免把整条记录糊在报错里。
func leaf(v any, path string) any {
	cur := v
	for _, tok := range strings.Split(strings.TrimPrefix(path, "$"), ".") {
		if tok == "" {
			continue
		}
		name, idxs := tok, []int{}
		if i := strings.IndexByte(tok, '['); i >= 0 {
			name = tok[:i]
			for _, part := range strings.Split(strings.TrimSuffix(tok[i:], "]"), "[") {
				if part == "" {
					continue
				}
				if n, err := strconv.Atoi(part); err == nil {
					idxs = append(idxs, n)
				}
			}
		}
		if name != "" {
			m, ok := cur.(map[string]any)
			if !ok {
				return cur
			}
			if cur, ok = m[name]; !ok {
				return nil
			}
		}
		for _, n := range idxs {
			arr, ok := cur.([]any)
			if !ok || n < 0 || n >= len(arr) {
				return cur
			}
			cur = arr[n]
		}
	}
	return cur
}

func render(v any) string {
	if s, ok := v.(string); ok {
		return strconv.Quote(s)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func decodeJSONL(data []byte) ([]any, error) {
	var out []any
	for n, line := range splitLines(data) {
		line = trimCR(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		var v any
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		out = append(out, v)
	}
	return out, nil
}

// DecodeRecords 把 fixture 解成强类型记录（测试侧按 scenario/stream 定位用）。
func DecodeRecords(data []byte) ([]Record, error) {
	var out []Record
	for n, line := range splitLines(data) {
		line = trimCR(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func splitLines(b []byte) [][]byte {
	var r [][]byte
	for len(b) > 0 {
		i := 0
		for i < len(b) && b[i] != '\n' {
			i++
		}
		r = append(r, b[:i])
		if i == len(b) {
			break
		}
		b = b[i+1:]
	}
	return r
}

func trimCR(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		return b[:len(b)-1]
	}
	return b
}

func compact(v any) string { b, _ := json.Marshal(v); return string(b) }

func diffPath(a, b any, p string) string {
	if reflect.TypeOf(a) != reflect.TypeOf(b) {
		return p
	}
	switch x := a.(type) {
	case map[string]any:
		y := b.(map[string]any)
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		for k := range y {
			if _, ok := x[k]; !ok {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			av, aok := x[k]
			bv, bok := y[k]
			if !aok || !bok {
				return p + "." + k
			}
			if d := diffPath(av, bv, p+"."+k); d != "" {
				return d
			}
		}
		return ""
	case []any:
		y := b.([]any)
		if len(x) != len(y) {
			return p + ".length"
		}
		for i := range x {
			if d := diffPath(x[i], y[i], fmt.Sprintf("%s[%d]", p, i)); d != "" {
				return d
			}
		}
		return ""
	default:
		if !reflect.DeepEqual(a, b) {
			return p
		}
		return ""
	}
}
