// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// Casos GT-04, GT-07, BK-G10, BK-G11, BK-G24).

func TestEveryAmbiguousCaseIsRefused(t *testing.T) {
	root, err := ParseJSON(resource(t, "ambiguity-corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := root.(*Object).Get("cases").([]any)
	if len(cases) < 40 {
		t.Fatal("corpus trivial")
	}
	g := New(&RecordingTelemetry{})
	c := orders(t, "enforce")
	for _, o := range cases {
		m := o.(*Object)
		name := m.Get("name").(string)
		r := NewRequest(m.Get("method").(string), m.Get("target").(string))
		for _, h := range m.Get("headers").([]any) {
			kv := h.([]any)
			r.Header(kv[0].(string), kv[1].(string))
		}
		if b, ok := m.Get("body").(string); ok {
			r.BodyString(b)
		}
		if b, ok := m.Get("body_hex").(string); ok {
			raw, _ := hex.DecodeString(b)
			r.Body(raw)
		}
		d := g.Evaluate(policy(c), r)
		if d.Action != Deny || d.Status != 400 || d.Reason != "ambiguous_input" {
			t.Errorf("%s: %v", name, d)
		}
	}
}

func TestAmbiguityInMonitorIsRecordedNotNormalized(t *testing.T) {
	r := NewRequest("GET", "/orders/%2e%2e/admin")
	d := New(&RecordingTelemetry{}).Evaluate(policy(orders(t, "monitor")), r)
	if d.Action != Allow || d.WouldDeny[0].Type != "encoded_dot" || r.Target() != "/orders/%2e%2e/admin" {
		t.Fatal(d)
	}
}

func TestContentLengthAndIdentityEncodingThatMatchAreFine(t *testing.T) {
	body := `{"sku":"ABC-1234","quantity":2}`
	g := New(&RecordingTelemetry{})
	r := postOrder(body).Header("content-length", "31")
	if d := g.Evaluate(policy(orders(t, "enforce")), r); d.Action != Allow {
		t.Fatal(d)
	}
	r = postOrder(body).Header("Content-Encoding", "identity")
	if d := g.Evaluate(policy(orders(t, "enforce")), r); d.Action != Allow {
		t.Fatal(d)
	}
	// Transfer-Encoding com K de Kelvin não passa por "chunked"
	r = NewRequest("POST", "/orders").Header("Content-Type", "application/json").Header("Transfer-Encoding", "chunKed").HeadersOnly()
	if d := g.Evaluate(policy(orders(t, "enforce")), r); d.Violation != "unsupported_transfer_encoding" {
		t.Fatal(d)
	}
}

func TestIntegerAtTheSafeLimitParses(t *testing.T) {
	v, err := ParseJSON([]byte(`{"a":9007199254740991}`))
	if err != nil || v.(*Object).Get("a") != int64(9007199254740991) {
		t.Fatal(v, err)
	}
}

func TestDecimalTextMatchesJava(t *testing.T) {
	for in, want := range map[string]string{"1.50": "1.5", "1e5": "1E+5", "0.000001": "0.000001", "0.0000001": "1E-7",
		"-2.500": "-2.5", "0.0": "0", "123.456e2": "12345.6", "1e-3": "0.001", "10.0": "1E+1"} {
		v, err := ParseJSON([]byte(in))
		if err != nil {
			t.Fatal(in, err)
		}
		if got := string(Canonical(v)); got != want {
			t.Errorf("%s: %s, esperado %s", in, got, want)
		}
	}
	v, _ := ParseJSON([]byte("1.50"))
	if v.(*Decimal).PlainString() != "1.50" {
		t.Fatal(v.(*Decimal).PlainString())
	}
}

func withSkuPattern(t *testing.T, p string) string {
	return strings.Replace(text(t, "orders.guard.json"), `"[A-Z]{3}-[0-9]{4}"`, `"`+strings.ReplaceAll(p, `\`, `\\`)+`"`, 1)
}

func refuse(t *testing.T, json string) string {
	t.Helper()
	_, err := CompileContracts([]byte(json))
	if err == nil {
		t.Fatal("aceitou")
	}
	return err.Error()
}

func TestNonLinearOrUnsupportedPatternsAreRefused(t *testing.T) { // GT-07
	for _, p := range []string{`(a+)\1`, `(?=a)a`, `(?!a)b`, `(?<=a)b`, `a*+`, `a++`, `(?<n>a)`, `\p{L}`, `a{1,100000}`} {
		if e := refuse(t, withSkuPattern(t, p)); !strings.Contains(e, "pattern") {
			t.Error(p, e)
		}
	}
}

func TestPatternAboveTheRouteCostIsRefused(t *testing.T) { // GT-07, BK-G11
	if e := refuse(t, withSkuPattern(t, "((a{1,40}){1,40}){1,40}")); !strings.Contains(e, "cost") {
		t.Fatal(e)
	}
}

func TestCelPredicatesAreRefused(t *testing.T) {
	json := strings.Replace(text(t, "orders.guard.json"), `"required": ["sku", "quantity"],`,
		`"required": ["sku", "quantity"], "cel": "size(self.sku) > 1",`, 1)
	if e := refuse(t, json); !strings.Contains(e, "cel") {
		t.Fatal(e)
	}
}

func TestUnknownKeysAndBadModesFailClosed(t *testing.T) {
	o := text(t, "orders.guard.json")
	for _, r := range [][2]string{
		{`"max_body_bytes": 4096`, `"max_body_byte": 4096`},
		{`"mode": "enforce"`, `"mode": "allow"`},
		{`"format": "possessio-guard/1"`, `"format": "possessio-guard/9"`},
		{`"format": "uuid"`, `"format": "uuidish"`},
		{`"maximum": 100`, `"maximum": 0`},
	} {
		refuse(t, strings.Replace(o, r[0], r[1], 1))
	}
}

func TestLinearPatternsStayLinear(t *testing.T) {
	r := mustRegex("(a+)+b")
	s := strings.Repeat("a", 100_000)
	t0 := time.Now()
	if r.Matches(s) {
		t.Fatal("casou")
	}
	if time.Since(t0) > 2*time.Second {
		t.Fatal("não linear")
	}
	if !r.Matches("aaab") {
		t.Fatal()
	}
}

func TestPatternSyntaxWorks(t *testing.T) {
	for _, c := range [][2]string{{"abc", "abc"}, {"[a-c]{2}", "ab"}, {`\d{3}`, "123"}, {"[^x]+", "abc"}, {"a?b*c+", "cc"},
		{"(ab|cd){2}", "abcd"}, {`\.`, "."}, {`[\w-]+`, "a_b-9"}, {"x{2,}", "xxx"}, {".", "é"}, {`\s`, "\t"}} {
		if !mustRegex(c[0]).Matches(c[1]) {
			t.Error(c)
		}
	}
	if mustRegex("[0-9]+").Matches("12a") || mustRegex("ab").Matches("xab") {
		t.Fatal("não ancorado")
	}
}

func TestRegexStateCountMatchesJava(t *testing.T) {
	// contagem de estados de referência (o custo do compilador depende dela)
	for p, n := range map[string]int{"abc": 4, "a|b": 5, "a*": 4, "a{2,4}": 7, "(ab|cd){2}": 13, "[A-Z]{3}-[0-9]{4}": 9,
		"x?y+z{0,3}": 13, ".*('|--|;).*": 15} {
		if got := mustRegex(p).States(); got != n {
			t.Errorf("%s: %d estados, esperado %d", p, got, n)
		}
	}
}

func TestCanonicalFormIsIndependentOfKeyOrderAndWhitespace(t *testing.T) { // BK-G10
	a := orders(t, "enforce")
	re := strings.ReplaceAll(strings.Replace(text(t, "orders.guard.json"), "\"application\": \"orders\",\n  \"release\": \"2026.11.1\",",
		`"release": "2026.11.1", "application": "orders",`, 1), "\n", " ")
	b := mustCompile(t, re)
	if string(a.CanonicalBytes()) != string(b.CanonicalBytes()) || a.Digest() != b.Digest() {
		t.Fatal("forma canônica mudou")
	}
	c := mustCompile(t, string(a.CanonicalBytes()))
	if string(a.CanonicalBytes()) != string(c.CanonicalBytes()) {
		t.Fatal("recompilar mudou")
	}
}

// Valores de referência (digest do contrato, bytes canônicos do patch, pacote): o mesmo contrato e o mesmo patch dão
// sempre os mesmos bytes, aqui e nas ferramentas de autoria, então digest e histórico de versões batem (BK-R).
func TestCanonicalBytesMatchReference(t *testing.T) {
	c := orders(t, "enforce")
	if c.Digest() != "00ded7956e5b9c69bc965a823574230edad8011ed7764a852d794facbcfe5a53" {
		t.Fatal("digest do contrato diverge da referência:", c.Digest())
	}
	p := patchOn(t, text(t, "patch-note-sqli.json"), c)
	const want = `{"action":"deny_match","demotion":{"refusal_multiple":3},"evidence":{"body":"{\"sku\":\"ABC-1234\",\"quantity\":1,\"note\":\"x' OR 1=1 --\"}","headers":[["Content-Type","application/json"]],"method":"POST","target":"/orders"},"expires_at":"2027-01-15T00:00:00Z","id":"VP-0001","issued_at":"2026-11-28T00:00:00Z","match":{"pattern":".*('|--|;).*"},"mode":"enforce","owner":"team-orders","reference":"CWE-89","target":{"application":"orders","field":"/note","release":"2026.11.1","route":"POST /orders"}}`
	if string(p.CanonicalBytes()) != want {
		t.Fatal("patch canônico diverge da referência:", string(p.CanonicalBytes()))
	}
	if d := sha256Hex(BuildBundle(7, KindHuman, c, []*VirtualPatch{p}).Payload()); d != "6b9de3197834b29ea82f08ffb371ee2a29bf863c7a31986e4c72b0048afe6b62" {
		t.Fatal("pacote diverge da referência:", d)
	}
}

// decodeUTF8 recusa forma longa, surrogate codificado, byte solto, sequência cortada e acima de U+10FFFF, e aceita
// U+FFFD escrito de verdade e o resto do UTF-8 válido sem mudar um byte.
func TestDecodeUTF8Strict(t *testing.T) {
	for _, bad := range []string{"\xc0\x80", "\xc1\xbf", "\xe0\x80\x80", "\xf0\x80\x80\x80", "\xed\xa0\x80", "\xed\xbf\xbf",
		"\x80", "a\xbfb", "\xc3", "\xe2\x82", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xff"} {
		if _, err := decodeUTF8([]byte(bad), "/x"); err == nil {
			t.Errorf("%q aceito", bad)
		} else if a, ok := err.(*Ambiguous); !ok || a.Type != "invalid_utf8" || a.Path != "/x" {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, good := range []string{"", "abc", "\xc2\xa9", "\xef\xbf\xbd", "\xed\x9f\xbf", "\xee\x80\x80", "\xf4\x8f\xbf\xbf", "ação ✓ 𝄞"} {
		if s, err := decodeUTF8([]byte(good), "/x"); err != nil || s != good {
			t.Errorf("%q: %q %v", good, s, err)
		}
	}
}

// peek devolve (byte, ok) em vez de int com sentinela: o fim da entrada continua recusado em qualquer ponto de um
// token, e bytes ≥ 0x80 continuam tratados como antes (dentro de string, UTF-8 estrito; fora, inválidos).
func TestParserEndOfInput(t *testing.T) {
	for _, in := range []string{"", " ", "{", `{"a"`, `{"a":`, `{"a":1`, `{"a":1,`, "[", "[1,", `"abc`, `"a\`, `"\u12`,
		`"\ud800\`, `"\ud800\u`, "t", "tru", "nul", "-", "1.", "1e", "1e+", "0x", "\x80", "{\x80}", "1\xc3"} {
		if _, err := ParseJSON([]byte(in)); err == nil {
			t.Errorf("%q aceito", in)
		}
	}
	for in, want := range map[string]any{`"ação"`: "ação", `"é"`: "é", "true": true, "null": nil, `"𝄞"`: "𝄞"} {
		got, err := ParseJSON([]byte(in))
		if err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if v, err := ParseJSON([]byte(`[0,-1,10]`)); err != nil || len(v.([]any)) != 3 {
		t.Errorf("números: %v %v", v, err)
	}
	if _, err := ParseJSON([]byte(`01`)); err == nil || err.Error() != "leading_zero" {
		t.Errorf("zero à esquerda: %v", err)
	}
}
