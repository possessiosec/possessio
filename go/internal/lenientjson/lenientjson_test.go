// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package lenientjson

import (
	"slices"
	"strings"
	"testing"
)

func TestTopLevelKeys(t *testing.T) {
	cases := []struct {
		in   string
		keys []string
		ok   bool
	}{
		{`{}`, nil, true},
		{`{"sub":"a","cnf":{"jkt":"x"}}`, []string{"sub", "cnf"}, true},
		{`{"cnf":1,"cnf":{"jkt":"x"}}`, []string{"cnf", "cnf"}, true},   // repetida: o estrito recusa, o tolerante lê
		{`{"cnf":{"jkt":"x"}}`, []string{"cnf"}, true},                  // escape desfeito
		{`{"jti":"cnf","n":[1,{"cnf":2}]}`, []string{"jti", "n"}, true}, // cnf dentro de valor não é chave de cima
		{`{"a":{"b":{"c":[[[]]]}},"z":null}`, []string{"a", "z"}, true},
		{`[1,2]`, nil, false},
		{`"cnf"`, nil, false},
		{`{"a":1`, nil, false},
		{`{"a":}`, nil, false},
		{`{"a":1}{"b":2}`, []string{"a"}, true}, // um backend que lê só o primeiro valor vê "a"
		{``, nil, false},
		{`{"a":1,}`, nil, false},
	}
	for _, c := range cases {
		keys, ok := TopLevelKeys([]byte(c.in))
		if ok != c.ok || !slices.Equal(keys, c.keys) {
			t.Errorf("%q: got %v %v, want %v %v", c.in, keys, ok, c.keys, c.ok)
		}
	}
}

func TestTopLevelKeysDeep(t *testing.T) {
	deep := `{"a":` + strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1) + `}`
	if _, ok := TopLevelKeys([]byte(deep)); ok {
		t.Fatal("aninhamento acima do limite precisa falhar (não sei)")
	}
	okDeep := `{"a":` + strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth) + `}`
	if _, ok := TopLevelKeys([]byte(okDeep)); !ok {
		t.Fatal("aninhamento no limite precisa ser lido")
	}
}

func FuzzTopLevelKeys(f *testing.F) {
	for _, s := range []string{`{}`, `{"cnf":{"jkt":"x"}}`, `{"cnf":1,"cnf":2}`, `{"CNF":1}`, `[`, `{"a":[{"b":[]}]}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		keys, ok := TopLevelKeys(raw)
		if !ok && keys != nil {
			t.Fatal("falha não pode devolver chaves")
		}
		// determinístico
		k2, ok2 := TopLevelKeys(raw)
		if ok != ok2 || !slices.Equal(keys, k2) {
			t.Fatal("leitura não determinística")
		}
	})
}
