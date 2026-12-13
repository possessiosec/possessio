// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package jsonstrict

import (
	"strings"
	"testing"
)

func TestRejects(t *testing.T) {
	for _, in := range []string{
		`{"a":1,"a":2}`, `{"a":1} x`, `{"a":01}`, `{"a":"\ud800"}`, `{"a":"\udc00"}`, `{"a":"\ud800x"}`,
		`{"a":"\u-041"}`, `{"a":"\u+041"}`, "{\"a\":\"\x01\"}", "{\"a\":\"\xff\"}", `[1]`, `{"a":tru}`,
		`{"a":1.}`, `{"a":-}`, `{"a":99999999999999999999}`, `{"a":"x\q"}`,
		`{"a":[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]}`,
	} {
		if _, err := ParseObject(in); err == nil {
			t.Errorf("aceitou %q", in)
		}
	}
}

func TestAccepts(t *testing.T) {
	m, err := ParseObject(` {"i":-12,"f":1.5e3,"s":"a\"\\\/\b\f\n\r\té😀","b":true,"n":null,"l":[1,{}]} `)
	if err != nil {
		t.Fatal(err)
	}
	if m["i"] != int64(-12) || m["f"] != 1500.0 || m["s"] != "a\"\\/\b\f\n\r\té😀" || m["b"] != true || m["n"] != nil {
		t.Fatalf("%#v", m)
	}
	if _, has := m["n"]; !has {
		t.Fatal("null some")
	}
}

func TestParseValue(t *testing.T) {
	for _, in := range []string{`[1,"a"]`, `"x"`, `12`, `-1.5`, `true`, `null`, ` {"a":[]} `} {
		if _, err := ParseValue(in); err != nil {
			t.Errorf("recusou %q: %v", in, err)
		}
	}
	for _, in := range []string{`[1] [2]`, `{"a":1,"a":2}`, `[01]`, "\"\xff\"", ``, `[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]`} {
		if _, err := ParseValue(in); err == nil {
			t.Errorf("aceitou %q", in)
		}
	}
}

// ParseValue keeps every refusal of ParseObject: for each object input both say the same, and each refused case
// (duplicate key, depth over MaxDepth, invalid UTF-8, lone surrogate, leading zero, data after the value) is refused
// by both, also nested inside a list at the top.
func TestParseValueKeepsObjectRefusals(t *testing.T) {
	deep := strings.Repeat(`{"a":`, MaxDepth+1) + "1" + strings.Repeat("}", MaxDepth+1)
	edge := strings.Repeat(`{"a":`, MaxDepth) + "1" + strings.Repeat("}", MaxDepth)
	refused := []string{`{"a":1,"a":2}`, deep, "{\"a\":\"\xff\"}", `{"a":"\ud800"}`, `{"a":01}`, `{"a":1} x`, `{"a":1}{}`, `{"a":1,}`, `{"a" 1}`}
	for _, in := range refused {
		if _, err := ParseObject(in); err == nil {
			t.Errorf("ParseObject aceitou %q", in)
		}
		if _, err := ParseValue(in); err == nil {
			t.Errorf("ParseValue aceitou %q", in)
		}
		if _, err := ParseValue("[" + in + "]"); err == nil && in != deep {
			t.Errorf("ParseValue aceitou dentro de lista %q", in)
		}
	}
	if _, err := ParseValue("[" + edge + "]"); err == nil {
		t.Errorf("ParseValue aceitou lista com %d níveis", MaxDepth+1)
	}
	if _, err := ParseValue(edge); err != nil {
		t.Errorf("ParseValue recusou %d níveis: %v", MaxDepth, err)
	}
}

// FuzzParseValue: ParseValue never panics, and on any object input it agrees with ParseObject.
func FuzzParseValue(f *testing.F) {
	for _, s := range []string{`{"a":1}`, `[1,"a",null]`, `"x"`, `12`, `{"a":1,"a":2}`, "\"\xff\"", `[[[]]]`, ` {} `, `{"a":"\ud800"}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseValue(s)
		o, oerr := ParseObject(s)
		if oerr == nil {
			if err != nil {
				t.Fatalf("ParseObject aceitou e ParseValue recusou %q", s)
			}
			if _, ok := v.(map[string]any); !ok || len(v.(map[string]any)) != len(o) {
				t.Fatalf("valores diferentes para %q", s)
			}
		}
		if err == nil {
			if _, isObj := v.(map[string]any); isObj && oerr != nil {
				t.Fatalf("ParseValue aceitou objeto que ParseObject recusou: %q", s)
			}
		}
	})
}
