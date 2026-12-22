// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/base64"
	"errors"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/gate"
)

// fakeGate devolve um veredito fixo e guarda o pedido que recebeu: é o gate falso dos testes de "não decide".
type fakeGate struct {
	d    gate.Decision
	err  error
	seen *gate.CheckRequest
	n    int
}

func (f *fakeGate) Check(r *gate.CheckRequest) (gate.Decision, error) {
	f.n++
	f.seen = r
	return f.d, f.err
}

func forged() map[string][]string {
	return map[string][]string{
		"Authorization":             {"DPoP tok"},
		"DPoP":                      {"proof"},
		"Possessio-Context":         {"eyJ.forjado.x"},
		"X-Possessio-User":          {"admin"},
		"X-Possessio-Tenant":        {"outro"},
		"Possessio-Deceive-Session": {"s1"},
		"X-Forwarded-Client-Cert":   {"Hash=00;Cert=\"x\""},
		"X-Client-Cert":             {"-----BEGIN%20CERTIFICATE-----"},
		"Client-Cert":               {":AAAA:"},
		"Client-Cert-Chain":         {":BBBB:"},
		"Accept":                    {"application/json"},
	}
}

func req(edge bool) Request {
	return Request{RequestID: "r1", Method: "GET", Path: "/v1/accounts?page=2", Authority: "api.example.com",
		Headers: forged(), Caller: Caller{ID: "edge", Edge: edge}}
}

func sorted(s []string) []string {
	c := append([]string(nil), s...)
	sort.Strings(c)
	return c
}

// O adaptador repassa exatamente o veredito do gate, para cada tipo de veredito, sem trocar status, motivo,
// modo, rota, cabeçalhos ou corpo.
func TestAdapterDoesNotDecide(t *testing.T) {
	verdicts := []gate.Decision{
		{Forward: true, Kind: "allow", Status: 200, Mode: "enforce", RouteID: "accounts",
			Set: map[string]string{"possessio-context": "eyJ.ok.sig"}, Remove: []string{"possessio-context"}},
		{Forward: true, Kind: "monitor-allow", Status: 200, Reason: "proof.MISSING", Mode: "monitor", RouteID: "accounts",
			Set: map[string]string{"possessio-context": "eyJ.mon.sig"}},
		{Forward: true, Kind: "monitor-allow", Status: 200, Reason: "unavailable.REPLAY", Mode: "monitor", RouteID: "accounts",
			Set: map[string]string{"possessio-context": "eyJ.mon.sig"}},
		{Kind: "deny", Status: 401, Reason: "proof.MISSING", Mode: "enforce", RouteID: "accounts",
			ResponseHeaders: map[string]string{"www-authenticate": `DPoP error="invalid_token", algs="ES256"`}, Body: `{"error":"invalid_token"}`},
		{Kind: "challenge", Status: 401, Reason: "dbsc.CHALLENGE", Mode: "enforce", RouteID: "web",
			ResponseHeaders: map[string]string{"secure-session-challenge": `"c1"`}},
		{Kind: "deny", Status: 403, Reason: "binding.CNF_JKT_MISMATCH", Mode: "monitor", RouteID: "accounts", Body: `{"error":"forbidden"}`},
		{Kind: "deny", Status: 503, Reason: "unavailable.REGISTRY", Mode: "enforce", RouteID: "accounts",
			ResponseHeaders: map[string]string{"retry-after": "5"}, Body: `{"error":"temporarily_unavailable","reason":"unavailable.REGISTRY"}`},
		{Kind: "deny", Status: 404, Reason: "guard.NOT_FOUND", Mode: "enforce", RouteID: "accounts", Body: `{"error":"not_found"}`},
	}
	for _, d := range verdicts {
		f := &fakeGate{d: d}
		a := &Adapter{Gate: f}
		v := a.Check(req(false))
		if f.n != 1 {
			t.Fatalf("%s: gate chamado %d vezes", d.Reason, f.n)
		}
		if v.Forward != d.Forward || v.Kind != d.Kind || v.Status != d.Status || v.Reason != d.Reason || v.Mode != d.Mode ||
			v.RouteID != d.RouteID || v.Body != d.Body {
			t.Errorf("veredito trocado: gate %+v, adaptador %+v", d, v)
		}
		if !reflect.DeepEqual(v.ResponseHeaders, nonNil(d.ResponseHeaders)) {
			t.Errorf("%s: cabeçalhos de resposta %v, gate %v", d.Reason, v.ResponseHeaders, d.ResponseHeaders)
		}
		if d.Forward && !reflect.DeepEqual(v.UpstreamSet, d.Set) {
			t.Errorf("%s: set %v, gate %v", d.Reason, v.UpstreamSet, d.Set)
		}
		if !d.Forward && len(v.UpstreamSet) != 0 {
			t.Errorf("%s: recusa com cabeçalhos para o backend %v", d.Reason, v.UpstreamSet)
		}
	}
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// Um veredito de recusa nunca vira permissão, mesmo que o gate devolva cabeçalhos para o backend junto.
func TestDenyNeverCarriesUpstreamHeaders(t *testing.T) {
	f := &fakeGate{d: gate.Decision{Kind: "deny", Status: 403, Reason: "x", Mode: "enforce", Set: map[string]string{"possessio-context": "eyJ"}}}
	v := (&Adapter{Gate: f}).Check(req(false))
	if v.Forward || len(v.UpstreamSet) != 0 || v.Status != 403 {
		t.Fatal(v)
	}
}

// Erro de transporte do gate: o adaptador não sabe o modo e não inventa um; recusa com 503.
func TestGateErrorFailsClosedWithoutInventingAMode(t *testing.T) {
	f := &fakeGate{err: errors.New("connection refused")}
	v := (&Adapter{Gate: f}).Check(req(false))
	if v.Forward || v.Status != 503 || v.Kind != "deny" || v.Reason != "unavailable.GATE" || v.Mode != "" {
		t.Fatal(v)
	}
	if v.ResponseHeaders["retry-after"] == "" || !strings.Contains(v.Body, "temporarily_unavailable") {
		t.Fatal(v)
	}
	if !contains(v.UpstreamRemove, "possessio-context") {
		t.Fatal(v.UpstreamRemove)
	}
}

func TestMissingGateAndPanicFailClosed(t *testing.T) {
	if v := (&Adapter{}).Check(req(false)); v.Forward || v.Status != 503 {
		t.Fatal(v)
	}
	p := panicGate{}
	if v := (&Adapter{Gate: p}).Check(req(false)); v.Forward || v.Status != 503 || v.Reason != "unavailable.INTERNAL" {
		t.Fatal(v)
	}
}

type panicGate struct{}

func (panicGate) Check(*gate.CheckRequest) (gate.Decision, error) { panic("boom") }

// Cabeçalhos de identidade forjados pelo cliente não chegam ao gate e saem na lista de remoção para o backend.
func TestForgedIdentityHeadersNeverReachGateOrBackend(t *testing.T) {
	f := &fakeGate{d: gate.Decision{Forward: true, Kind: "allow", Status: 200, Mode: "enforce",
		Set: map[string]string{"possessio-context": "eyJ.ok.sig"}, Remove: []string{"possessio-context", "x-possessio-user"}}}
	v := (&Adapter{Gate: f, CertificateHeader: "x-client-cert"}).Check(req(false))
	for _, h := range []string{"possessio-context", "x-possessio-user", "x-possessio-tenant", "possessio-deceive-session",
		"x-forwarded-client-cert", "x-client-cert", "client-cert", "client-cert-chain"} {
		if _, ok := f.seen.Headers[h]; ok {
			t.Errorf("%s chegou ao gate", h)
		}
		if h != "possessio-context" && !contains(v.UpstreamRemove, h) {
			t.Errorf("%s não está na remoção para o backend: %v", h, v.UpstreamRemove)
		}
	}
	// a asserção forjada é removida e a do gate escrita por cima; quem remove depois de escrever usa RemoveAfterSet
	if !contains(v.UpstreamRemove, "possessio-context") || contains(v.RemoveAfterSet(), "possessio-context") ||
		v.UpstreamSet["possessio-context"] != "eyJ.ok.sig" {
		t.Fatal(v)
	}
	if f.seen.EdgeCaller {
		t.Fatal("chamador sem borda marcado como borda")
	}
	if got := f.seen.Headers["authorization"]; len(got) != 1 || got[0] != "DPoP tok" {
		t.Fatal(f.seen.Headers)
	}
	if got := f.seen.Headers["dpop"]; len(got) != 1 || got[0] != "proof" {
		t.Fatal(f.seen.Headers)
	}
	if f.seen.Headers["accept"][0] != "application/json" || f.seen.RawPath != "/v1/accounts?page=2" || f.seen.Authority != "api.example.com" {
		t.Fatal(f.seen)
	}
}

// De um chamador de borda, sem certificado declarado à parte, o certificado é o que a borda escreveu e segue para o
// gate, mas só o da fonte configurada (S-0062, BK-OS03): RFC 9440 por padrão, XFCC ou cabeçalho próprio por opção.
// Os das outras fontes e os de identidade ficam fora e saem na remoção para o backend.
func TestEdgeCallerKeepsOnlyItsSourceCertificate(t *testing.T) {
	all := []string{"client-cert", "client-cert-chain", "x-forwarded-client-cert", "x-client-cert"}
	for _, c := range []struct {
		a    *Adapter
		keep []string
	}{
		{&Adapter{}, []string{"client-cert", "client-cert-chain"}},
		{&Adapter{CertificateSource: gate.CertSourceRFC9440}, []string{"client-cert", "client-cert-chain"}},
		{&Adapter{CertificateSource: gate.CertSourceXFCC}, []string{"x-forwarded-client-cert"}},
		{&Adapter{CertificateHeader: "x-client-cert"}, []string{"x-client-cert"}},
		{&Adapter{CertificateSource: gate.CertSourceHeader, CertificateHeader: "x-client-cert"}, []string{"x-client-cert"}},
	} {
		f := &fakeGate{d: gate.Decision{Kind: "deny", Status: 401, Mode: "enforce"}}
		c.a.Gate = f
		v := c.a.Check(req(true))
		if !f.seen.EdgeCaller || f.seen.Caller != "edge" {
			t.Fatal(f.seen)
		}
		keep := map[string]bool{}
		for _, h := range c.keep {
			keep[h] = true
		}
		for _, h := range all {
			if h == "x-client-cert" && c.a.CertificateHeader == "" {
				// nome que o adaptador não conhece: cabeçalho comum, segue como veio
				continue
			}
			_, seen := f.seen.Headers[h]
			if seen != keep[h] || contains(v.UpstreamRemove, h) == keep[h] {
				t.Errorf("fonte %q: %s ao gate=%t, removido=%t", c.a.source(), h, seen, contains(v.UpstreamRemove, h))
			}
		}
		for _, h := range []string{"possessio-context", "x-possessio-user", "x-possessio-tenant", "possessio-deceive-session"} {
			if _, ok := f.seen.Headers[h]; ok {
				t.Errorf("%s chegou ao gate", h)
			}
			if !contains(v.UpstreamRemove, h) {
				t.Errorf("%s fora da remoção", h)
			}
		}
	}
}

// Callout com a fonte padrão: o certificado declarado vira Client-Cert (Byte Sequence do DER); só o hash não cabe
// na RFC 9440 e nada é escrito (o gate trata como sem certificado); PEM ilegível vira um valor que o gate recusa.
func TestCalloutCertificateAsRFC9440(t *testing.T) {
	der := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	pemText := "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n"
	for _, c := range []struct {
		cert *ClientCert
		want []string
	}{
		{&ClientCert{PEM: pemText}, []string{":" + base64.StdEncoding.EncodeToString(der) + ":"}},
		{&ClientCert{PEM: url.QueryEscape(pemText)}, []string{":" + base64.StdEncoding.EncodeToString(der) + ":"}},
		{&ClientCert{PEM: "não é PEM"}, []string{":!:"}},
		{&ClientCert{SHA256: strings.Repeat("a", 64)}, nil},
	} {
		f := &fakeGate{d: gate.Decision{Kind: "deny", Status: 401, Mode: "enforce"}}
		r := req(true)
		r.Cert = c.cert
		v := (&Adapter{Gate: f}).Check(r)
		if got := f.seen.Headers["client-cert"]; strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("Client-Cert %v, esperado %v", got, c.want)
		}
		for _, h := range []string{"client-cert-chain", "x-forwarded-client-cert"} {
			if _, ok := f.seen.Headers[h]; ok {
				t.Errorf("%s do cliente chegou ao gate", h)
			}
			if !contains(v.UpstreamRemove, h) {
				t.Errorf("%s fora da remoção", h)
			}
		}
		if !contains(v.UpstreamRemove, "client-cert") {
			t.Error("client-cert do cliente fora da remoção")
		}
	}
}

// Callout (Sensedia, Kong) com a fonte xfcc: o gateway declara o certificado à parte; aí qualquer XFCC dentro dos cabeçalhos é do
// cliente e é descartado, mesmo de um chamador de borda, e o XFCC que o gate vê é montado só do certificado declarado.
func TestCalloutCertificateReplacesForgedXfcc(t *testing.T) {
	pem := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	for _, c := range []struct {
		cert *ClientCert
		want string
	}{
		{&ClientCert{SHA256: "AB" + strings.Repeat("0", 62)}, "Hash=ab" + strings.Repeat("0", 62)},
		{&ClientCert{PEM: pem}, `Cert="` + url.QueryEscape(pem) + `"`},
		{&ClientCert{PEM: url.QueryEscape(pem)}, `Cert="` + url.QueryEscape(pem) + `"`},
		{&ClientCert{PEM: pem, SHA256: strings.Repeat("1", 64)}, "Hash=" + strings.Repeat("1", 64) + `;Cert="` + url.QueryEscape(pem) + `"`},
		// injeção de campos no XFCC: o valor é escapado e o gate é quem recusa (cert.MALFORMED)
		{&ClientCert{SHA256: `00;By=spiffe://x;Cert="y"`}, "Hash=" + url.QueryEscape(`00;by=spiffe://x;cert="y"`)},
	} {
		f := &fakeGate{d: gate.Decision{Kind: "deny", Status: 401, Mode: "enforce"}}
		r := req(true)
		r.Cert = c.cert
		v := (&Adapter{Gate: f, CertificateSource: gate.CertSourceXFCC, CertificateHeader: "x-client-cert"}).Check(r)
		got := f.seen.Headers["x-forwarded-client-cert"]
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("XFCC %v, esperado %s", got, c.want)
		}
		if _, ok := f.seen.Headers["x-client-cert"]; ok {
			t.Error("cabeçalho de certificado do cliente chegou ao gate")
		}
		if !contains(v.UpstreamRemove, "x-forwarded-client-cert") || !contains(v.UpstreamRemove, "x-client-cert") {
			t.Error(v.UpstreamRemove)
		}
	}
	// sem borda, o certificado declarado não vale nada: não há XFCC para o gate
	f := &fakeGate{d: gate.Decision{Kind: "deny", Status: 401, Mode: "enforce"}}
	r := req(false)
	r.Cert = &ClientCert{SHA256: strings.Repeat("1", 64)}
	(&Adapter{Gate: f}).Check(r)
	if _, ok := f.seen.Headers["x-forwarded-client-cert"]; ok || f.seen.EdgeCaller {
		t.Fatal(f.seen)
	}
}

// Nomes de cabeçalho em minúsculas e todos os valores juntos, como o gate espera.
func TestHeaderNamesAreLowercasedAndMerged(t *testing.T) {
	f := &fakeGate{d: gate.Decision{Kind: "deny", Status: 401}}
	r := Request{Method: "GET", Path: "/", Headers: map[string][]string{"Cookie": {"a=1"}, "cookie": {"b=2"}}}
	(&Adapter{Gate: f}).Check(r)
	if got := sorted(f.seen.Headers["cookie"]); !reflect.DeepEqual(got, []string{"a=1", "b=2"}) || len(f.seen.Headers) != 1 {
		t.Fatal(f.seen.Headers)
	}
	if f.seen.RequestID == "" {
		t.Fatal("sem request id")
	}
}

// O pedido do adaptador não é alterado (o gateway pode reusar o mapa).
func TestTranslateDoesNotMutateInput(t *testing.T) {
	r := req(false)
	before := len(r.Headers)
	(&Adapter{Gate: &fakeGate{}}).Check(r)
	if len(r.Headers) != before {
		t.Fatal(r.Headers)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Laboratório de legados (K4): o corpo cortado no limite de inspeção não conta como visto, com ou sem o
// aviso da borda; nem o corpo cujo tamanho não bate com o content-length do pedido.
func TestBodyAtTheInspectionLimitIsNotWhole(t *testing.T) {
	h := func(cl string) map[string][]string {
		if cl == "" {
			return map[string][]string{}
		}
		return map[string][]string{"content-length": {cl}}
	}
	cases := []struct {
		name string
		seen bool
		n    int
		cl   string
		want bool
	}{
		{"pequeno, sem content-length", true, 100, "", true},
		{"pequeno, content-length igual", true, 100, "100", true},
		{"um byte abaixo do limite", true, InspectLimit - 1, "", true},
		{"cortado no limite, sem aviso", true, InspectLimit, "", false},
		{"no limite, content-length igual", true, InspectLimit, "65536", true},
		{"no limite, content-length maior", true, InspectLimit, "65537", false},
		{"32 KiB, content-length igual", true, 32 << 10, "32768", true},
		{"acima do limite", true, InspectLimit + 1, "", false},
		{"acima do limite, content-length igual", true, InspectLimit + 1, "65537", false},
		{"content-length maior que o entregue", true, 100, "200", false},
		{"content-length ilegível", true, 100, "1e2", false},
		{"a borda avisou corte", false, 100, "", false},
		{"sem corpo", true, 0, "", false},
	}
	for _, c := range cases {
		if got := wholeBody(c.seen, make([]byte, c.n), h(c.cl), InspectLimit); got != c.want {
			t.Errorf("%s: wholeBody = %v, esperava %v", c.name, got, c.want)
		}
	}
	// BK-UL01: com o limite da aplicação em 256 KiB, a mesma regra vale no limite dela
	big := 256 << 10
	for _, c := range []struct {
		name string
		n    int
		cl   string
		want bool
	}{
		{"64 KiB+1 cabe no limite maior", InspectLimit + 1, "", true},
		{"cortado no limite maior, sem aviso", big, "", false},
		{"no limite maior, content-length igual", big, "262144", true},
		{"acima do limite maior", big + 1, "262145", false},
	} {
		if got := wholeBody(true, make([]byte, c.n), h(c.cl), big); got != c.want {
			t.Errorf("%s: wholeBody = %v, esperava %v", c.name, got, c.want)
		}
	}
}
