// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package challenge

import (
	"crypto/sha256"
	"encoding/base64"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestNavigationDetection(t *testing.T) {
	h := func(kv ...string) map[string][]string {
		m := map[string][]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = append(m[kv[i]], kv[i+1])
		}
		return m
	}
	cases := []struct {
		method string
		h      map[string][]string
		want   bool
	}{
		{"GET", h("sec-fetch-mode", "navigate", "accept", "text/html"), true},
		{"HEAD", h("sec-fetch-mode", "navigate"), true},
		{"GET", h("accept", "text/html,*/*"), true}, // navegador sem Fetch Metadata
		{"POST", h("sec-fetch-mode", "navigate", "accept", "text/html"), false},
		{"GET", h("sec-fetch-mode", "cors", "accept", "text/html"), false},
		{"GET", h("sec-fetch-mode", "navigate", "sec-fetch-mode", "navigate"), false},
		{"GET", h("accept", "text/html", "x-requested-with", "XMLHttpRequest"), false},
		{"GET", h("accept", "application/json"), false},
		{"GET", h(), false},
	}
	for i, c := range cases {
		if got := Navigation(c.method, c.h); got != c.want {
			t.Errorf("caso %d: %v, quero %v", i, got, c.want)
		}
	}
}

func TestStripPassCookie(t *testing.T) {
	rest, had := StripPassCookie([]string{"a=1; " + ChallengeCookie + "=p1.x.y", "b=2"})
	if !had || rest != "a=1; b=2" {
		t.Fatalf("%q %v", rest, had)
	}
	if rest, had := StripPassCookie([]string{"a=1"}); had || rest != "a=1" {
		t.Fatalf("%q %v", rest, had)
	}
	if rest, had := StripPassCookie([]string{ChallengeCookie + "=x"}); !had || rest != "" {
		t.Fatalf("%q %v", rest, had)
	}
}

// BK-CH51: dois cookies de passe contam como nenhum; o cookie vale como o cabeçalho, preso ao sujeito.
func TestCookiePassBindingAndDuplicates(t *testing.T) {
	e, _ := engine(t, defaults(t), true)
	o := e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{}, Navigation: true})
	g := e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{HeaderSolution: {solveFor(t, o)}, HeaderPassCookie: {"1"}}})
	if !g.Pass || len(g.Cookies) != 1 || !strings.Contains(g.Cookies[0], "; Secure; HttpOnly; SameSite=Lax") ||
		!strings.Contains(g.Cookies[0], "Max-Age=300;") {
		t.Fatalf("%+v", g)
	}
	c := strings.SplitN(g.Cookies[0], ";", 2)[0]
	if !e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{"cookie": {c}}}).Pass {
		t.Fatal("cookie do passe não vale")
	}
	if e.Evaluate(Request{Subject: "ip:2", Headers: map[string][]string{"cookie": {c}}}).Pass {
		t.Fatal("cookie de outro sujeito passou")
	}
	if e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{"cookie": {c + "; " + c}}}).Pass {
		t.Fatal("dois cookies de passe passaram")
	}
	sdk := e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{}})
	g = e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{HeaderSolution: {solveFor(t, sdk)}}})
	if !g.Pass || len(g.Cookies) != 0 {
		t.Fatalf("SDK não pediu cookie e recebeu: %+v", g)
	}
}

// BK-CH54: a página vai com CSP que só libera o próprio estilo e o próprio script, pelo hash.
func TestBrowserPageCSP(t *testing.T) {
	e, _ := engine(t, defaults(t), true)
	o := e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{}, Navigation: true})
	csp := o.ResponseHeaders["content-security-policy"]
	if !strings.HasPrefix(o.ResponseHeaders["content-type"], "text/html") || o.ResponseHeaders["cache-control"] != "no-store" ||
		!strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") || o.ResponseHeaders[HeaderChallenge] == "" {
		t.Fatalf("%+v", o.ResponseHeaders)
	}
	for _, tag := range []string{"script", "style"} {
		start := strings.Index(o.Body, "<"+tag+">") + len(tag) + 2
		end := strings.Index(o.Body, "</"+tag+">")
		sum := sha256.Sum256([]byte(o.Body[start:end]))
		if !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
			t.Fatalf("hash do %s fora da CSP", tag)
		}
	}
}

// BK-CH12 no navegador: o script da página, rodado no Node com um documento falso, acha uma solução que o motor aceita.
func TestBrowserPageScriptSolves(t *testing.T) {
	// O Node é exigido: sem ele o teste falha, nunca pula. O lane go roda onde há Node (runner do Actions e Mac).
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatalf("node é necessário para este teste: %v", err)
	}
	e, _ := engine(t, defaults(t), true)
	o := e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{}, Navigation: true})
	tok := strings.TrimPrefix(o.ResponseHeaders[HeaderChallenge], "pow ")
	harness := "var tok=" + strconv.Quote(tok) + ",bits=\"18\",sent=null;\n" + `
globalThis.document={querySelector:function(){return{getAttribute:function(n){return n==="content"?tok:bits}}},getElementById:function(){return null}};
globalThis.sessionStorage={getItem:function(){return null},setItem:function(){},removeItem:function(){}};
globalThis.location={href:"https://site.example/x",replace:function(){}};
globalThis.fetch=function(u,o){sent=o.headers["possessio-pow"];console.log(sent+"|"+o.headers["possessio-pass-cookie"]);process.exit(0);return new Promise(function(){})};
setTimeout(function(){console.log("timeout");process.exit(1)},60000);
` + pageScript
	// Comando e argumentos fixos; o script vai pela entrada padrão.
	cmd := exec.Command("node", "-")
	cmd.Stdin = strings.NewReader(harness)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	sol, flag, _ := strings.Cut(strings.TrimSpace(string(out)), "|")
	if flag != "1" || !strings.HasPrefix(sol, tok+"~") {
		t.Fatalf("saída %q", out)
	}
	g := e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{HeaderSolution: {sol}}})
	if !g.Pass {
		t.Fatalf("solução do script recusada: %+v", g)
	}
}

func defaults(t *testing.T) Config {
	t.Helper()
	c, err := ParseConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// BK-CH51: o risco do pedido (rajada de subrecursos) não derruba o passe do cookie; o do cabeçalho segue BK-RS21.
func TestCookiePassHoldsUnderRisk(t *testing.T) {
	e, _ := engine(t, defaults(t), true)
	o := e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{}, Navigation: true})
	g := e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{HeaderSolution: {solveFor(t, o)}, HeaderPassCookie: {"1"}}})
	c := strings.SplitN(g.Cookies[0], ";", 2)[0]
	risk := Risk{Enforce: true, ExtraBits: 6} // só ritmo: ExtraBitsNoRhythm 0
	if !e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{"cookie": {c}}, Risk: risk}).Pass {
		t.Fatal("cookie do passe recusado pelo risco do subrecurso")
	}
	// Risco que não é ritmo (lista de endereço, impressão TLS) sobe o piso também para o cookie.
	listed := Risk{Enforce: true, ExtraBits: 6, ExtraBitsNoRhythm: 6}
	if e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{"cookie": {c}}, Risk: listed}).Pass {
		t.Fatal("cookie do passe ignorou risco que não é ritmo")
	}
	if e.Evaluate(Request{Subject: "ip:1", Headers: map[string][]string{HeaderPass: {g.ResponseHeaders[HeaderPass]}}, Risk: risk}).Pass {
		t.Fatal("passe do cabeçalho deixou de seguir o risco")
	}
}
