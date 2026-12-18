// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// Mais condições da decisão que uma mudança semeada alterava sem nenhum teste ver, além das de decision_table_test.go.

// ctxClaims lê o Possessio-Context que a decisão entrega ao backend.
func ctxClaims(t *testing.T, d Decision) map[string]any {
	t.Helper()
	p := strings.Split(d.Set["possessio-context"], ".")
	if len(p) != 3 {
		t.Fatalf("sem contexto: %+v", d)
	}
	raw, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		t.Fatal(err)
	}
	c, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestModuleMethodsReachTheBackend(t *testing.T) {
	f := sessionFix(t, "enforce", "dbsc")
	f.g.mods["dbsc"] = moduleFunc{r: ModuleResult{OK: true, AMR: []string{"dbsc"}}}
	d := f.g.Check(bare("GET", "/app/home"))
	if !d.Forward {
		t.Fatalf("sessão conferida em bloqueio: %+v", d)
	}
	if amr, _ := ctxClaims(t, d)["amr"].([]any); !slices.Contains(amr, any("dbsc")) {
		t.Errorf("amr %v sem o método do módulo", amr)
	}
}

func TestPlainHeadersNameTheCheckedDevice(t *testing.T) {
	f := r4(t, "monitor", false)
	cfg := f.g.cfg.Load()
	cfg.PlainHeaders["accounts"] = PlainHeaders{Backend: "accounts", Owner: "team", SetAt: f.now, ExpiresAt: f.now.Add(time.Hour)}
	if d := f.g.Check(userReq(f, "GET", "/v1/accounts/1")); d.Set["x-possessio-device"] != "d1" || d.Set["x-possessio-user"] != "user-1" || d.Set["x-possessio-checks"] != "passed" {
		t.Errorf("aparelho conferido: %+v", d.Set)
	}
	d := f.g.Check(loose(f))
	if _, has := d.Set["x-possessio-device"]; !d.Forward || has || d.Set["x-possessio-checks"] != "failed" {
		t.Errorf("sem aparelho conferido: %+v", d)
	}
}

func TestRepeatedXfccIsRefused(t *testing.T) {
	leaf := devIssue(t, "leaf", ec(t), nil, false)
	e := &eval{cfg: &Config{CertificateSource: CertSourceXFCC}, req: &CheckRequest{EdgeCaller: true, Headers: map[string][]string{xfccHeader: {xfccOf(leaf), xfccOf(leaf)}}}}
	(&Gate{}).certificate(e)
	if e.failure != "cert.XFCC_MULTIPLE" || e.x5t != nil {
		t.Errorf("%q %v", e.failure, e.x5t)
	}
}

func TestOwnCertificateHeaderFollowsThePolicyLimits(t *testing.T) {
	leaf, root := devIssue(t, "leaf", ec(t), nil, false), devIssue(t, "root", ec(t), nil, true)
	small := server.DefaultCertLimits
	small.MaxCertDER = len(leaf.der) - 1
	pol, err := server.NewClientCertPolicy([]byte(pemText(root)), small, func() time.Time { return devNow })
	if err != nil {
		t.Fatal(err)
	}
	g := &Gate{}
	g.SetClientCertPolicy(pol)
	e := &eval{cfg: &Config{CertificateSource: CertSourceHeader, CertificateHeader: "x-cert"}, req: &CheckRequest{EdgeCaller: true, Headers: map[string][]string{"x-cert": {url.QueryEscape(pemText(leaf))}}}}
	g.certificate(e)
	if e.failure != "cert.TOO_LARGE" {
		t.Errorf("%q", e.failure)
	}
}

func TestChallengeExemptsOnlyWhatWasChecked(t *testing.T) {
	c := newFixture(t, true)
	c.posture.Set(true)
	f := r4(t, "monitor", false)
	f.g.ch = c.g.ch
	for name, x := range map[string]struct {
		e    eval
		pass bool
	}{
		"aparelho":                  {eval{device: &server.DeviceRecord{}}, true},
		"certificado conferido":     {eval{certChecked: true}, true},
		"certificado que não serve": {eval{certChecked: true, failure: "cert.X"}, false},
		"nada conferido":            {eval{}, false},
	} {
		e := x.e
		e.cfg, e.req, e.mode = f.g.cfg.Load(), bare("GET", "/v1/files/a"), "monitor"
		e.route = e.cfg.Routes[0]
		if _, stopped := f.g.challenge(&e, Decision{Forward: true, Kind: "allow"}); stopped == x.pass {
			t.Errorf("%s: desafiado %v", name, stopped)
		}
	}
}

func TestChallengeSubject(t *testing.T) {
	for want, e := range map[string]eval{
		"ip:192.0.2.7": {req: &CheckRequest{SourceAddress: "192.0.2.7"}},
		"anon":         {req: &CheckRequest{}},
	} {
		if got := e.subject(); got != want {
			t.Errorf("%q, quero %q", got, want)
		}
	}
}

// Só um jwk que o gate não consegue ler do jeito estrito é um "não sei"; proof sem jwk não é.
func TestUnverifiedProofJKT(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) + ".e30.x" }
	for name, x := range map[string]struct {
		proof   string
		unknown bool
	}{
		"sem ponto":        {"lixo", false},
		"não é base64":     {"%%%.e30.x", false},
		"sem jwk":          {enc(`{"alg":"ES256"}`), false},
		"jwk de outro":     {enc(`{"jwk":{"kty":"nenhum"}}`), false},
		"jwk repetido":     {enc(`{"jwk":{},"jwk":{}}`), true},
		"jwk noutra caixa": {enc(`{"JWK":{},"JWK":{}}`), true},
	} {
		if jkt, unknown := unverifiedProofJKT(x.proof); jkt != "" || unknown != x.unknown {
			t.Errorf("%s: %q %v", name, jkt, unknown)
		}
	}
}

// Token empacotado cujo base64 usa "-" e "_", com um caractere estranho no meio: o Node lê os dois como "+" e "/".
func TestPackedURLAlphabetWithJunk(t *testing.T) {
	f := r4(t, "monitor", false)
	// o texto antes do token põe "-" e "_" em posições que deslocam tudo se forem pulados
	pack := base64.RawURLEncoding.EncodeToString([]byte(`{"a":"~~~>>>???>","t":"` + f.tok("user-1", f.dev) + `"}`))
	if !strings.ContainsAny(pack, "-") || !strings.ContainsAny(pack, "_") {
		t.Fatal("o exemplo precisa dos dois caracteres", pack[:40])
	}
	r := f.base("monitor", "GET", "/v1/files/a")
	r.Headers["cookie"] = []string{"s=" + breakEvery(pack, 16, "!")}
	if d := f.g.Check(r); d.Forward {
		t.Errorf("token vinculado passou: %s %q", d.Kind, d.Reason)
	}
}

// Um token fora do lugar é motivo por si, mesmo sem sujeito que o cadastro possa conhecer.
func TestTokenOutOfPlaceWithoutSubjectIsStillNamed(t *testing.T) {
	f := r4(t, "enforce", false)
	tok := f.tok("", f.dev)
	out, _ := strayBody([]byte(`{"t":"`+tok+`"}`), map[string][]string{"content-type": {"application/json"}})
	if out.reason != "token.OUTSIDE_AUTHORIZATION" {
		t.Errorf("%+v", out)
	}
}
