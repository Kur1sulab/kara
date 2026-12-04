// Package parity provides the offline, fixture-backed comparison used by CI.
package parity

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
)

// Compare compares two JSONL streams. Object key order is insignificant, but
// record order and array order are significant. Errors name the record and
// JSON path, so a drift cannot silently become a green test.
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
		return fmt.Errorf("record count: want %d, got %d (missing or extra record)", len(a), len(b))
	}
	for i := range a {
		if path := diffPath(a[i], b[i], "$"); path != "" {
			return fmt.Errorf("record %d field %s differs: want %s, got %s", i, path, compact(a[i]), compact(b[i]))
		}
	}
	return nil
}

func decodeJSONL(data []byte) ([]any, error) {
	var out []any
	for n, line := range splitLines(data) {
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
