// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"crypto/rand"
	"slices"
	"strings"
	"testing"
)

// Tabelas das funções que leem o pedido como um backend leria. Cada linha fixa uma condição que uma mudança semeada no
// código alterava sem nenhum teste ver.

func TestCookieChunksQuotes(t *testing.T) {
	for in, want := range map[string]string{
		`s.0="ab"; s.1="cd"`:  "abcd",  // valor entre aspas perde as aspas
		`s.0=ab"; s.1=cd; e=`: `ab"cd`, // só uma aspa: fica como veio
		`s.0="ab; s.1=cd`:     `"abcd`,
		`s.1=cd; s.0=ab`:      "cdab",
	} {
		if got := cookieChunks([]string{in}); got[0] != want {
			t.Errorf("%s: %q, quero %q", in, got[0], want)
		}
	}
	if got := cookieChunks([]string{`s.1=cd; s.0=ab`}); len(got) != 2 || got[1] != "abcd" {
		t.Errorf("pedaços fora de ordem: %q", got)
	}
}

func TestDecodeBodyLimits(t *testing.T) {
	big := gz(strings.Repeat("a", maxScan+10))
	if p, ok := decodeBody(big, []string{"gzip"}); ok || len(p) != maxScan {
		t.Errorf("descomprimido grande demais: %d bytes, inteiro=%v", len(p), ok)
	}
	if p, ok := decodeBody(gz(strings.Repeat("a", maxScan)), []string{"gzip"}); !ok || len(p) != maxScan {
		t.Errorf("no limite: %d bytes, inteiro=%v", len(p), ok)
	}
	noise := make([]byte, 4096)
	_, _ = rand.Read(noise)
	whole := gz(string(noise))
	if p, ok := decodeBody(whole[:len(whole)/2], []string{"gzip"}); ok || len(p) == 0 || !bytes.HasPrefix(noise, p) {
		t.Errorf("cortado no meio: %d bytes, inteiro=%v; quero a parte que abriu", len(p), ok)
	}
	if p, ok := decodeBody(whole[:12], []string{"gzip"}); ok || p != nil {
		t.Errorf("cortado antes do primeiro byte: %v %v", p, ok)
	}
}

func TestCompressedFormFieldNamesAreRead(t *testing.T) {
	h := map[string][]string{"content-type": {"application/x-www-form-urlencoded"}, "content-encoding": {"gzip"}}
	if st, unknown := strayBody(gz("a=1&access_token=opaco"), h); st.reason != "token.QUERY" || unknown {
		t.Errorf("access_token no formulário comprimido: %q %v", st.reason, unknown)
	}
}

func TestBodyCanCarryToken(t *testing.T) {
	h := func(ct, cl string) map[string][]string {
		m := map[string][]string{}
		if ct != "" {
			m["content-type"] = []string{ct}
		}
		if cl != "" {
			m["content-length"] = []string{cl}
		}
		return m
	}
	for _, c := range []struct {
		h    map[string][]string
		some bool
		want bool
	}{
		{h("application/json", ""), false, false}, {h("application/json", "0"), false, false},
		{h("application/json", "3"), false, true}, {h("application/json", "x"), false, true},
		{h("application/json", ""), true, true}, {h("", "3"), false, true},
		{h("image/png", "3"), false, false}, {h("Video/mp4; a=b", "3"), false, false},
		{h("application/octet-stream", "3"), false, false}, {h("application/pdf", "3"), false, false},
		{h("text/plain", "3"), false, true},
		{map[string][]string{"transfer-encoding": {"chunked"}}, false, true},
	} {
		if got := bodyCanCarryToken(c.h, c.some); got != c.want {
			t.Errorf("%v %v: %v", c.h, c.some, got)
		}
	}
}

func TestMethodOverridesTable(t *testing.T) {
	part := func(sep, tail string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"_method\"" + sep + tail
	}
	for _, c := range []struct {
		name, body, enc string
		want            []string
		ambiguous       bool
	}{
		{"formulário", "a=1&_method=DELETE", "", []string{"DELETE"}, false},
		{"formulário comprimido", "a=1&_method=DELETE", "gzip", []string{"DELETE"}, false},
		{"JSON", `{"_method":"DELETE"}`, "", []string{"DELETE"}, false},
		{"JSON com número", `{"_method":5}`, "", nil, true},
		{"multipart com CRLF", part("\r\n\r\n", "DELETE\r\n--b--"), "", []string{"DELETE"}, false},
		{"multipart com LF", part("\n\n", "DELETE\n--b--"), "", []string{"DELETE"}, false},
		{"multipart com LF antes de um CRLF", part("\n\n", "DELETE\r\n\r\nPUT"), "", []string{"DELETE"}, false},
		{"multipart com CRLF antes de um LF", part("\r\n\r\n", "DELETE\n\nPUT"), "", []string{"DELETE"}, false},
		{"multipart sem linha em branco", part("", ""), "", nil, true},
		{"multipart cortado no valor curto", part("\r\n\r\n", "DELETE"), "", []string{"DELETE"}, false},
		{"multipart cortado num valor longo", part("\r\n\r\n", strings.Repeat("x", 65)), "", nil, true},
		{"nada", "a=1", "", nil, false},
	} {
		r := &CheckRequest{RawPath: "/", Headers: map[string][]string{}, Body: []byte(c.body)}
		if c.enc != "" {
			r.Headers["content-encoding"], r.Body = []string{c.enc}, gz(c.body)
		}
		got, amb := methodOverrides(r)
		if c.enc != "" { // os bytes comprimidos também são lidos, e dão mais um valor sem sentido
			got = slices.DeleteFunc(got, func(s string) bool { return s != "DELETE" })
		}
		if !slices.Equal(got, c.want) || amb != c.ambiguous {
			t.Errorf("%s: %q %v, quero %q %v", c.name, got, amb, c.want, c.ambiguous)
		}
	}
	if v := multipartValue("texto", "ausente"); v != nil {
		t.Errorf("cabeçalho que não está no texto: %q", *v)
	}
}

func TestRepeatedValueIsChargedOnce(t *testing.T) {
	v := strings.Repeat(" ", maxScan-1024)
	if st := strayTokens("/", map[string][]string{"x-a": {v}, "x-b": {v}}); st.reason != "" {
		t.Errorf("o mesmo valor duas vezes foi cobrado duas vezes: %q", st.reason)
	}
	if st := strayTokens("/", map[string][]string{"x-a": {v}, "x-b": {v + " "}}); st.reason != "request.TOO_LARGE_TO_INSPECT" {
		t.Errorf("valores diferentes acima do teto: %q", st.reason)
	}
}

func TestScanWorkLimitIsARefusal(t *testing.T) {
	v := strings.Repeat("ey", 20000) + ".aa.bb"
	if st := strayTokens("/", map[string][]string{"x-a": {v}}); st.reason != "request.TOO_LARGE_TO_INSPECT" {
		t.Errorf("trabalho acima do teto não recusou: %q", st.reason)
	}
}

func TestUTF7Table(t *testing.T) {
	for in, want := range map[string]string{
		"a+-b":     "a+b", // "+-" é "+"
		"+-":       "+",
		"+":        "+",
		"a+ b":     "a+ b",
		"+AC4-x":   ".x",
		"+AC4 x":   ". x", // o "-" final é opcional
		"+AC4AL-":  ".",   // a sobra não vira "não decodificou"
		"+A":       "+A",
		"+/////w-": "+/////w-", // sem nenhum caractere ASCII: um "+" comum
		"+AC4-+-":  ".+",
	} {
		if got := utf7Decode(in); got != want {
			t.Errorf("%q: %q, quero %q", in, got, want)
		}
	}
}

func TestHexAndJSONEscapes(t *testing.T) {
	for c := range 256 {
		if got, want := isHex(byte(c)), strings.IndexByte("0123456789abcdefABCDEF", byte(c)) >= 0; got != want {
			t.Errorf("isHex(%q) = %v", byte(c), got)
		}
	}
	for in, want := range map[string]string{`a\/b`: "a/b", `\"`: `"`, `\\`: `\`, `.`: ".", `\u00zz`: `\u00zz`, `\n`: `\n`, `x\`: `x\`} {
		if got := jsonUnescape(in); got != want {
			t.Errorf("%q: %q, quero %q", in, got, want)
		}
	}
}

func TestLooseTextTable(t *testing.T) {
	const s = "texto com mais de vinte e quatro letras"
	enc := func(x string) string { return strings.TrimRight(b64u.EncodeToString([]byte(x)), "=") }
	read := func(v string) string {
		var bits []byte
		for i := range len(v) {
			if b := sixBits[v[i]]; b < 64 {
				bits = append(bits, b)
			}
		}
		out := ""
		looseText(bits, func(d string) { out += d })
		return out
	}
	for in, want := range map[string]string{
		enc(s + "\x01" + s):   s + " " + s,
		enc(s + "\x7f" + s):   s + " " + s,
		enc(s + "\xe9" + s):   s + " " + s,
		enc(s + "\t\n\r\x00"): s + "\t\n\r\x00",
		enc(s+"aaa") + "A":    s + "aaa", // 42 bytes: sobra um caractere
	} {
		if got := read(in); got != want {
			t.Errorf("%q: %q, quero %q", in, got, want)
		}
	}
	if read(enc(strings.Repeat("\xff\x01\x02", 30))) != "" {
		t.Error("binário foi lido como texto")
	}
	if read("****") != "" {
		t.Error("fora do alfabeto foi lido como texto")
	}
}

func TestStraySubjectsOfEveryType(t *testing.T) {
	for payload, want := range map[string]struct {
		subs   []string
		reason string
	}{
		`{"sub":"ana"}`:   {[]string{"ana"}, ""},
		`{"sub":""}`:      {nil, ""},
		`{"sub":42}`:      {[]string{"42"}, ""},
		`{"sub":true}`:    {[]string{"true"}, ""},
		`{"sub":null}`:    {nil, ""},
		`{"sub":["a"]}`:   {nil, "token.OUTSIDE_AUTHORIZATION"},
		`{"sub":{"a":1}}`: {nil, "token.OUTSIDE_AUTHORIZATION"},
	} {
		st := strayTokens("/", map[string][]string{"x-a": {unsignedJWT(payload)}})
		if !slices.Equal(st.subs, want.subs) || st.reason != want.reason {
			t.Errorf("%s: %q %q", payload, st.subs, st.reason)
		}
	}
	if !jsonHeader("eyJhIjoxfQ==") || !jsonHeader("eyJhIjoxfQ") || jsonHeader("YWJj") {
		t.Error("cabeçalho JSON com e sem preenchimento")
	}
}
