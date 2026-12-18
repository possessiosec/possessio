// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"math"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Condições da decisão que uma mudança semeada no código alterava sem nenhum teste ver.

type seenRegistry struct {
	Registry
	ch chan Observation
}

func (s seenRegistry) Observe(o Observation) { s.ch <- o }

// observed troca o observador do gate e devolve o que a decisão registrou (ou nil).
func observed(f *r4fix, r *CheckRequest) (Decision, *Observation) {
	ch := make(chan Observation, 4)
	f.g.observer = NewObserver(seenRegistry{f.devs, ch}, 4)
	d := f.g.Check(r)
	select {
	case o := <-ch:
		return d, &o
	case <-time.After(300 * time.Millisecond):
		return d, nil
	}
}

// userReq é o pedido do dono do aparelho d1, com a própria chave.
func userReq(f *r4fix, method, path string) *CheckRequest {
	tok := f.tok("user-1", f.dev)
	atk := f.atk
	f.atk = f.dev
	r := f.own(method, path)
	f.atk = atk
	proof := sign(f.dev, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": pubJWK(f.dev)},
		map[string]any{"jti": "jti-user-" + method + path, "htm": method, "htu": chOrigin + strings.SplitN(path, "?", 2)[0], "iat": f.now.Unix(), "ath": server.Ath(tok)})
	r.Headers["authorization"], r.Headers["dpop"] = []string{"DPoP " + tok}, []string{proof}
	return r
}

func TestDeviceRouteDecisionsAreObserved(t *testing.T) {
	f := r4(t, "enforce", false)
	if d, o := observed(f, userReq(f, "GET", "/v1/accounts/1")); !d.Forward || o == nil || *o.Outcome != "allow" || o.DeviceID == nil || *o.DeviceID != "d1" || *o.Sub != "user-1" {
		t.Errorf("passagem: %+v, observação %+v", d, o)
	}
	if d, o := observed(f, f.own("GET", "/v1/accounts/1")); d.Forward || o == nil || *o.Outcome != d.Reason || o.DeviceID != nil {
		t.Errorf("recusa: %+v, observação %+v", d, o)
	}
	if d, o := observed(f, userReq(f, "GET", "/v1/files/1")); !d.Forward || o != nil {
		t.Errorf("rota sem aparelho não gera observação: %+v %+v", d, o)
	}
}

// loose: token ao portador de quem não tem aparelho, com a prova de uma chave qualquer, na rota que exige aparelho.
func loose(f *r4fix) *CheckRequest {
	const path = "/v1/accounts/1"
	r, tok := bare("GET", path), f.tok("user-9", nil)
	r.Headers["authorization"], r.Headers["dpop"] = []string{"DPoP " + tok}, []string{f.proofFor(f.atk, "GET", path, tok)}
	return r
}

// Em monitor, o pedido de quem ainda não tem aparelho passa e ainda assim fica registrado, também quando a resposta
// final é o desafio ou a recusa do corpo não inspecionado.
func TestRelaxedDeviceRouteOutcomesAreObserved(t *testing.T) {
	f := r4(t, "monitor", false)
	if d, o := observed(f, loose(f)); !d.Forward || o == nil || *o.Outcome != "monitor-allow" {
		t.Errorf("passagem em monitor: %+v %+v", d, o)
	}
	r := loose(f)
	r.Headers["content-type"], r.Headers["content-length"] = []string{"application/json"}, []string{"9"}
	if d, o := observed(f, r); d.Reason != "request.BODY_NOT_INSPECTED" || o == nil || *o.Outcome != d.Reason {
		t.Errorf("corpo não inspecionado: %+v %+v", d, o)
	}
	c := newFixture(t, true)
	c.posture.Set(true)
	f.g.ch = c.g.ch
	if d, o := observed(f, loose(f)); d.Kind != "challenge" || o == nil || *o.Outcome != d.Reason {
		t.Errorf("desafio: %+v %+v", d, o)
	}
}

func TestAmbiguousOverrideKeepsTheRouteMode(t *testing.T) {
	f := r4(t, "monitor", false)
	d := f.g.Check(withBody(bare("POST", "/v1/files/a"), "application/json", []byte(`{"_method":5}`)))
	if d.Forward || d.Reason != "route.METHOD_OVERRIDE" || d.Mode != "monitor" {
		t.Errorf("%+v", d)
	}
}

type stubSignature struct{ calls *int }

func (s stubSignature) Handle(*Context) (SignatureResult, error) {
	*s.calls++
	return SignatureResult{Action: SigRespond, Status: 200, Reason: "bsig.SCRIPT", Body: "ok"}, nil
}

func TestBrowserSignatureModule(t *testing.T) {
	const raw = `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"i","audience":"a","jwks":{"keys":[]}},
"defaultOrigin":"https://api.example.com","routes":[{"id":"web","match":"/**","backend":"b","require":"browser-sig"},
{"id":"pub","match":"/v1/**","backend":"b","require":"dpop","mode":"off","owner":"team","setAt":"2027-01-14T08:00:00Z","expiresAt":"2027-01-28T08:00:00Z","changedBy":"x"}]}`
	now := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	cfg, err := ParseConfig(raw, now, map[string]bool{"browser-sig": true})
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clock := func() time.Time { return now }
	build := func(o Options) (g *Gate, panicked bool) {
		defer func() { panicked = recover() != nil }()
		return NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &MemoryRegistry{}, server.AssertionKey{Kid: "k", Priv: priv}, o), false
	}
	if _, p := build(Options{}); !p {
		t.Error("subiu sem o módulo que a rota exige")
	}
	calls := 0
	g, p := build(Options{BrowserSignature: stubSignature{&calls}})
	if p {
		t.Fatal("não subiu com o módulo")
	}
	if d := g.Check(bare("GET", BrowserSigPrefix+"sw.js")); d.Forward || d.Kind != "respond" || d.Body != "ok" || calls != 1 {
		t.Errorf("caminho próprio do módulo: %+v, %d chamadas", d, calls)
	}
	if d := g.Check(bare("GET", "/v1/x")); !d.Forward || calls != 1 {
		t.Errorf("rota comum não vai ao módulo: %+v, %d chamadas", d, calls)
	}
	// sem o módulo, o prefixo é um caminho como outro
	f := r4(t, "off", false)
	if d := f.g.Check(bare("GET", BrowserSigPrefix+"sw.js")); d.Reason == "bsig.NOT_FOUND" {
		t.Errorf("sem módulo: %+v", d)
	}
}

func TestNumericSubjectWithSessionPasses(t *testing.T) {
	f := sessionFix(t, "monitor", "dbsc")
	f.g.mods["dbsc"] = moduleFunc{r: ModuleResult{OK: true}}
	r := bare("GET", "/app/home")
	r.Headers["authorization"] = []string{"Bearer " + f.tok(42, nil)}
	// o usuário 42 tem aparelho, e o pedido traz a prova da sessão: o sujeito é verificado, não é um "não sei"
	if d := f.g.Check(r); !d.Forward {
		t.Errorf("sujeito numérico verificado com sessão conferida: %+v", d)
	}
}

func TestModuleStatusIsNormalized(t *testing.T) {
	f := sessionFix(t, "enforce", "dbsc")
	for in, want := range map[int]int{401: 401, 403: 403, 500: 403, 200: 403} {
		f.g.mods["dbsc"] = moduleFunc{r: ModuleResult{Reason: "dbsc.X", Status: in}}
		tok := bare("GET", "/app/home")
		if d := f.g.Check(tok); d.Forward || d.Status != want {
			t.Errorf("módulo devolveu %d: %d %q, quero %d", in, d.Status, d.Reason, want)
		}
	}
}

func TestNativeClientWithoutDeviceOnBrowserRoute(t *testing.T) {
	f := newBrowserFixture(t, false)
	if d := f.g.Check(f.native(f.dev, "GET", "/x", "user-1")); !d.Forward || len(f.flow.calls) != 1 || !f.flow.calls[0].device {
		t.Fatalf("aparelho conferido: %+v %+v", d, f.flow.calls)
	}
	for _, r := range f.g.cfg.Load().Routes {
		if r.ID == "web" {
			r.Mode, r.ExpiresAt = "monitor", f.now.Add(time.Hour)
		}
	}
	// em monitor, a prova de uma chave sem aparelho passa, e o fluxo tem de saber que nenhum aparelho foi conferido
	r := &r4fix{now: f.now, idp: f.idp, atk: f.stray}
	tok := r.tok("user-2", nil)
	q := bare("GET", "/x")
	q.Headers["authorization"], q.Headers["dpop"] = []string{"DPoP " + tok}, []string{r.proofFor(f.stray, "GET", "/x", tok)}
	if d := f.g.Check(q); !d.Forward || len(f.flow.calls) != 2 || f.flow.calls[1].device {
		t.Errorf("sem aparelho conferido: %+v, %d chamadas", d, len(f.flow.calls))
	}
}

func TestCertificateInContextOnlyWhenChecked(t *testing.T) {
	leaf := devIssue(t, "leaf", ec(t), nil, false)
	f := r4(t, "enforce", false)
	x5t := server.X5tS256(leaf.der)
	r := f.own("GET", "/v1/files/a")
	// fixtures sem edge.certificateSource: a fonte é a padrão, RFC 9440 (S-0062)
	r.EdgeCaller, r.Headers["client-cert"] = true, []string{sf(leaf)}
	d := f.g.Check(r)
	if !d.Forward {
		t.Fatalf("%+v", d)
	}
	if c := claimsOf(t, d.Set["possessio-context"]); c["x5t#S256"] != nil {
		t.Errorf("certificado que nada conferiu foi para o backend: %v", c["x5t#S256"])
	}
	// token vinculado ao certificado, numa rota de sessão: o vínculo confere e o certificado vale
	s := sessionFix(t, "enforce", "dbsc")
	s.g.mods["dbsc"] = moduleFunc{r: ModuleResult{OK: true}}
	now := s.now.Unix()
	tok := sign(s.idp, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"}, map[string]any{"iss": "https://idp.example.com",
		"aud": "api", "sub": "u", "iat": now, "exp": now + 600, "cnf": map[string]any{"x5t#S256": x5t}})
	q := bare("GET", "/app/home")
	q.EdgeCaller, q.Headers["authorization"], q.Headers["client-cert"] = true, []string{"Bearer " + tok}, []string{sf(leaf)}
	d = s.g.Check(q)
	if !d.Forward || d.RateKey != "x5t:"+x5t {
		t.Fatalf("%+v", d)
	}
	if c := claimsOf(t, d.Set["possessio-context"]); c["x5t#S256"] != x5t {
		t.Errorf("certificado conferido não foi para o backend: %v", c)
	}
}

func TestCertificateInputReasons(t *testing.T) {
	leaf := devIssue(t, "leaf", ec(t), nil, false, func(c *x509.Certificate) { c.DNSNames = []string{strings.Repeat("a", 60) + ".example.com"} })
	root := devIssue(t, "root", ec(t), nil, true)
	small := server.DefaultCertLimits
	small.MaxCertDER = len(leaf.der) - 1
	pol, err := server.NewClientCertPolicy([]byte(pemText(root)), small, func() time.Time { return devNow })
	if err != nil {
		t.Fatal(err)
	}
	tight := &Gate{}
	tight.SetClientCertPolicy(pol)
	by := "spiffe://example.org/possessio/gate"
	good := xfccOf(leaf)
	noBy := strings.TrimPrefix(good, "By="+by+";")
	pem := url.QueryEscape(pemText(leaf))
	for _, c := range []struct {
		name   string
		g      *Gate
		cfg    Config
		h      map[string][]string
		reason string
	}{
		{"XFCC ilegível", &Gate{}, Config{CertificateSource: CertSourceXFCC}, map[string][]string{xfccHeader: {`Hash="aberto`}}, "cert.MALFORMED"},
		{"limite da política", tight, Config{CertificateSource: CertSourceXFCC}, map[string][]string{xfccHeader: {good}}, "cert.TOO_LARGE"},
		{"By esperado", &Gate{}, Config{CertificateSource: CertSourceXFCC, XfccBy: by}, map[string][]string{xfccHeader: {good}}, ""},
		{"By de outro", &Gate{}, Config{CertificateSource: CertSourceXFCC, XfccBy: by + "2"}, map[string][]string{xfccHeader: {good}}, "cert.XFCC_BY"},
		{"sem By", &Gate{}, Config{CertificateSource: CertSourceXFCC, XfccBy: by}, map[string][]string{xfccHeader: {noBy}}, "cert.XFCC_BY"},
		{"cabeçalho próprio", &Gate{}, Config{CertificateSource: CertSourceHeader, CertificateHeader: "x-cert"}, map[string][]string{"x-cert": {pem}}, ""},
		{"cabeçalho próprio repetido", &Gate{}, Config{CertificateSource: CertSourceHeader, CertificateHeader: "x-cert"}, map[string][]string{"x-cert": {pem, pem}}, "cert.XFCC_MULTIPLE"},
		{"cabeçalho próprio com lixo", &Gate{}, Config{CertificateSource: CertSourceHeader, CertificateHeader: "x-cert"}, map[string][]string{"x-cert": {"lixo"}}, "cert.MALFORMED"},
		{"cabeçalho próprio com outro bloco PEM", &Gate{}, Config{CertificateSource: CertSourceHeader, CertificateHeader: "x-cert"}, map[string][]string{"x-cert": {url.QueryEscape("-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n")}}, "cert.MALFORMED"},
		{"cabeçalho próprio com escape inválido", &Gate{}, Config{CertificateSource: CertSourceHeader, CertificateHeader: "x-cert"}, map[string][]string{"x-cert": {"%zz"}}, "cert.MALFORMED"},
	} {
		e := &eval{cfg: &c.cfg, req: &CheckRequest{EdgeCaller: true, Headers: c.h}}
		c.g.certificate(e)
		if e.failure != c.reason || (e.x5t != nil) != (c.reason == "") {
			t.Errorf("%s: %q x5t=%v, quero %q", c.name, e.failure, e.x5t != nil, c.reason)
		}
	}
}

func TestRemovedHeadersAreListedOnce(t *testing.T) {
	list := func(certHeader string) []string {
		e := &eval{cfg: &Config{CertificateHeader: certHeader}, req: &CheckRequest{Headers: map[string][]string{"x_possessio_user": {"a"}}}}
		(&Gate{}).identityHeaders(e)
		return e.remove
	}
	l := list("x-cert")
	if !slices.Contains(l, "x-cert") || !slices.Contains(l, xfccHeader) || !slices.Contains(l, "x_possessio_user") {
		t.Errorf("falta cabeçalho na lista: %q", l)
	}
	for _, l := range [][]string{l, list("")} {
		s := slices.Sorted(slices.Values(l))
		if slices.Contains(l, "") || len(slices.Compact(s)) != len(l) {
			t.Errorf("nome vazio ou repetido: %q", l)
		}
	}
	// o mesmo cabeçalho pelo caminho da lista fixa e pelo do certificado entra uma vez só
	if l := list(IdentityHeaders[0]); len(slices.Compact(slices.Sorted(slices.Values(l)))) != len(l) {
		t.Errorf("repetido: %q", l)
	}
}

func TestRefusalBodies(t *testing.T) {
	for reason, want := range map[string]string{"": "", "proof.MISSING": "invalid_token", "proof.JTI": "invalid_dpop_proof",
		"token.EXPIRED": "invalid_token", "binding.X": "invalid_token", "route.X": "forbidden"} {
		got := body(reason)
		var m map[string]string
		if want == "" && got == "" {
			continue
		}
		if err := json.Unmarshal([]byte(got), &m); err != nil || m["error"] != want {
			t.Errorf("%q: %q", reason, got)
		}
	}
}

func TestNumbersAndOversizedClaims(t *testing.T) {
	for f, want := range map[float64]string{math.Inf(1): "", math.Inf(-1): "", 42: "42", 1e21: "1e+21", 1e-7: "1e-7"} {
		if got := floatText(f); got != want {
			t.Errorf("%v: %q, quero %q", f, got, want)
		}
	}
	if floatText(math.NaN()) != "" {
		t.Error("NaN virou texto")
	}
	if !cnfAmbiguous("a." + strings.Repeat("b", maxScan+1) + ".c") {
		t.Error("corpo grande demais para ler conta como vinculado")
	}
	if cnfAmbiguous("a.b") || cnfAmbiguous(unsignedJWT(`{"sub":"x"}`)) {
		t.Error("token sem cnf contou como vinculado")
	}
}
