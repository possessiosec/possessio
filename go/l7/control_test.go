// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"regexp"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/waf"
)

// controlPaths are :path values the edge refuses with 400 (BK-L7-65, ST-769), whatever the WAF mode.
var controlPaths = []string{
	"/static/a%00b", "/static/a%2500b", "/static/a%252500b", "/static/a%u0000b", "/static/a%U0000b",
	"/static/a%01b", "/static/a%1Fb", "/static/a%7fb", "/static/a%0Ab", "/static/a%0d%0aSet-Cookie:x", "/static/a%09b",
	"/static/a\x00b", "/static/a\tb", "/static/a\x7fb",
	"/search?q=a%00b", "/search?q=a%2500b", "/search?q=%u0000", "/search?q=%1b[31m", "/search?q=%7F", "/search?q=a\x01b",
	"/a?b=1&c=%25%2500",
}

// ordinaryPaths pass the edge route: line breaks and TAB in the query (a GET form), UTF-8, literal percent.
var ordinaryPaths = []string{
	"/", "/v1/accounts/1?page=2", "/contact?msg=a%0D%0Ab", "/search?q=a%09b", "/promo?off=10%25", "/produtos/a%C3%A7%C3%BAcar",
	"/search?q=%u00e9", "/a%20b", "/a%2Fb", "/files/100%25.txt", "/search?q=%30%30", "/a?x=%2", "/%u12",
}

// O regex é RE2 (Envoy safe_regex, casamento inteiro); o regexp do Go aceita a mesma sintaxe e, com ^ e $, casa igual.
func TestControlBytePathRegex(t *testing.T) {
	re := regexp.MustCompile(ControlBytePathRegex)
	for _, p := range controlPaths {
		if !re.MatchString(p) {
			t.Errorf("%q must match", p)
		}
	}
	for _, p := range ordinaryPaths {
		if re.MatchString(p) {
			t.Errorf("%q must not match", p)
		}
	}
}

// A rota da borda nunca recusa o que o WAF deixa passar: todo :path que ela casa, o WAF também recusa com a regra
// 18060 em monitor (a borda é a parte do WAF que vale com o filtro removido).
func TestControlByteEdgeIsInsideTheWAF(t *testing.T) {
	re := regexp.MustCompile(ControlBytePathRegex)
	in, err := waf.NewInspector(waf.Default(waf.ModeMonitor), discard{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append(append([]string{}, controlPaths...), ordinaryPaths...) {
		v := in.Inspect(waf.Request{Headers: [][2]string{{":method", "GET"}, {":path", p}, {":authority", "api.example.com"}}})
		refused := v.Block && v.Rule == waf.RuleControlByte
		if re.MatchString(p) && !refused {
			t.Errorf("%q: the edge refuses it, the WAF does not (%+v)", p, v)
		}
		if !re.MatchString(p) && refused && !strings.Contains(p, "%25%30") {
			t.Errorf("%q: the WAF refuses it, the edge does not", p)
		}
	}
}

// Toda borda que carrega o bloco early-routes tem o 400 de byte de controle como primeira rota, antes das rotas da
// aplicação, sem WAF nem gate.
func TestEdgesRefuseControlBytesFirst(t *testing.T) {
	want := `name: ":path", string_match: { safe_regex: { regex: "` + yamlQuoted(ControlBytePathRegex) + `" } }`
	for _, rel := range append(append([]string{}, EnvoyFiles...), productionEdge) {
		body := blockIn(t, read(t, rel), "early-routes")
		first := strings.Index(body, "- match:")
		if first < 0 || !strings.Contains(body[first:strings.Index(body[first:], "\n")+first], want) {
			t.Errorf("%s: the first early route is not the control byte refusal", rel)
			continue
		}
		if !strings.Contains(body, "direct_response: { status: 400 }") {
			t.Errorf("%s: control byte route without a 400", rel)
		}
	}
}

type discard struct{}

func (discard) Printf(string, ...any) {}
