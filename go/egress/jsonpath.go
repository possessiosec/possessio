// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// step is one segment of a simple JSON path (BK-QC25): a member name, optionally followed by [*].
type step struct {
	name string // "" for the root array in "$[*]"
	all  bool
}

var member = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// parsePath accepts "$.a", "$.a.b", "$.items[*].owner" and "$[*].owner".
func parsePath(p string) ([]step, error) {
	if !strings.HasPrefix(p, "$") || len(p) > 256 {
		return nil, fmt.Errorf("owner field %q: must start with $", p)
	}
	rest := p[1:]
	var out []step
	if strings.HasPrefix(rest, "[*]") {
		out = append(out, step{all: true})
		rest = rest[3:]
	}
	for rest != "" {
		if rest[0] != '.' {
			return nil, fmt.Errorf("owner field %q: expected .name", p)
		}
		rest = rest[1:]
		end := strings.IndexAny(rest, ".[")
		if end < 0 {
			end = len(rest)
		}
		s := step{name: rest[:end]}
		if !member.MatchString(s.name) {
			return nil, fmt.Errorf("owner field %q: bad member name", p)
		}
		rest = rest[end:]
		if strings.HasPrefix(rest, "[*]") {
			s.all = true
			rest = rest[3:]
		} else if strings.HasPrefix(rest, "[") {
			return nil, fmt.Errorf("owner field %q: only [*] is supported", p)
		}
		out = append(out, s)
	}
	if len(out) == 0 || (len(out) == 1 && out[0].name == "") {
		return nil, fmt.Errorf("owner field %q: names no field", p)
	}
	return out, nil
}

// ownerValues returns the values found at the paths, as text: strings as they are, numbers as written, anything
// else as its JSON text. An absent path gives nothing (BK-QC25). ok is false when the body is not JSON.
func ownerValues(body []byte, paths [][]step) (vals []string, ok bool) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var doc any
	if err := d.Decode(&doc); err != nil {
		return nil, false
	}
	for _, p := range paths {
		walk(doc, p, &vals)
	}
	return vals, true
}

func walk(v any, p []step, out *[]string) {
	if len(p) == 0 {
		switch x := v.(type) {
		case string:
			*out = append(*out, x)
		case json.Number:
			*out = append(*out, x.String())
		case nil:
		default:
			b, _ := json.Marshal(x)
			*out = append(*out, string(b))
		}
		return
	}
	s := p[0]
	cur := v
	if s.name != "" {
		m, ok := v.(map[string]any)
		if !ok {
			return
		}
		if cur, ok = m[s.name]; !ok {
			return
		}
	}
	if s.all {
		a, ok := cur.([]any)
		if !ok {
			return
		}
		for _, e := range a {
			walk(e, p[1:], out)
		}
		return
	}
	walk(cur, p[1:], out)
}

func isJSON(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	return ct == "application/json" || strings.HasSuffix(ct, "+json")
}
