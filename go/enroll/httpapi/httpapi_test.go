// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"possessiosec.com/possessio/go/enroll"
	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/labca"
	"possessiosec.com/possessio/go/server"
)

var b64u = base64.RawURLEncoding

func coord(n *big.Int) string { b := make([]byte, 32); n.FillBytes(b); return b64u.EncodeToString(b) }

func pubJWK(k *ecdsa.PrivateKey) map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "x": coord(k.X), "y": coord(k.Y)}
}

func sign(k *ecdsa.PrivateKey, header, payload any) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	in := b64u.EncodeToString(h) + "." + b64u.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, k, sum[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64u.EncodeToString(sig)
}

func p256() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }

func csrOf(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// fakeInstalled aceita a evidência "ok" e recusa o resto.
type fakeInstalled struct{}

func (fakeInstalled) VerifyInstalledKey(e enroll.InstalledKeyEvidence, _ []byte, _ time.Time) (enroll.InstalledKeyResult, error) {
	if len(e.Evidence) == 1 && string(e.Evidence[0]) == "ok" {
		return enroll.InstalledKeyResult{Level: enroll.Attested}, nil
	}
	return enroll.InstalledKeyResult{}, errors.New("evidência recusada")
}

const origin = "https://enroll.example.com"

type fixture struct {
	t        *testing.T
	now      time.Time
	idp      *ecdsa.PrivateKey
	ca       *labca.Issuer
	registry *enroll.InMemoryDeviceRegistry
	srv      *Server
	public   *httptest.Server
	operator *httptest.Server
	jti      atomic.Int64
}

func newFixture(t *testing.T, cfg enroll.EnrollmentConfig) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Now().Truncate(time.Second), idp: p256(), registry: enroll.NewInMemoryDeviceRegistry()}
	clock := func() time.Time { return f.now }
	profile := pki.DefaultDeviceProfile()
	ca, err := labca.Generate(f.now, 365*24*time.Hour, profile)
	if err != nil {
		t.Fatal(err)
	}
	f.ca = ca
	issuer := enroll.NewPkiCertificateIssuer(pki.NewCheckedIssuer(ca, profile, clock), ca.CA)
	svc, err := enroll.NewEnrollmentService(enroll.Deps{Config: cfg, Clock: clock, Challenges: enroll.NewInMemoryChallengeStore(),
		Attestation: enroll.NoEnrollmentTimeAttestation{}, InstalledKey: fakeInstalled{}, Issuer: issuer, Registry: f.registry,
		Audit: &enroll.InMemoryAuditLog{}})
	if err != nil {
		t.Fatal(err)
	}
	jwk := pubJWK(f.idp)
	jwk["kid"], jwk["use"], jwk["alg"] = "idp-1", "sig", "ES256"
	jwks, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
	f.srv = &Server{Service: svc, Registry: f.registry, Clock: clock, Log: func(string) {},
		Tokens: &server.TokenVerifier{Keys: server.NewJwksResolver(func() (string, error) { return string(jwks), nil }, time.Minute, clock),
			Issuer: "https://idp.example.com", Audience: "enroll", Clock: clock},
		Proofs: server.NewValidator(server.ValidatorConfig{Clock: clock}),
		Config: Config{PublicOrigin: origin, Scopes: []string{"enroll"}, StepUpClaim: "acr", StepUpValues: []string{"mfa"}}}
	f.public = httptest.NewUnstartedServer(f.srv.Public())
	pool := x509.NewCertPool()
	pool.AddCert(ca.CA())
	f.public.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	f.public.StartTLS()
	f.operator = httptest.NewServer(f.srv.Operator())
	t.Cleanup(func() { f.public.Close(); f.operator.Close() })
	return f
}

type tokenOpt func(map[string]any)

func stepUp(c map[string]any)  { c["acr"] = "mfa" }
func noScope(c map[string]any) { c["scope"] = "profile" }
func authAt(t time.Time) tokenOpt {
	return func(c map[string]any) { c["auth_time"] = t.Unix() }
}
func boundTo(k *ecdsa.PrivateKey) tokenOpt {
	return func(c map[string]any) { j, _ := server.Thumbprint(pubJWK(k)); c["cnf"] = map[string]any{"jkt": j} }
}

func (f *fixture) token(sub string, opts ...tokenOpt) string {
	now := f.now.Unix()
	c := map[string]any{"iss": "https://idp.example.com", "aud": "enroll", "sub": sub, "iat": now, "exp": now + 600, "scope": "openid enroll"}
	for _, o := range opts {
		o(c)
	}
	return sign(f.idp, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"}, c)
}

func (f *fixture) proof(k *ecdsa.PrivateKey, path, tok string) string {
	return sign(k, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": pubJWK(k)},
		map[string]any{"jti": fmt.Sprintf("jti-%08d", f.jti.Add(1)), "htm": "POST", "htu": origin + path, "iat": f.now.Unix(), "ath": server.Ath(tok)})
}

type reply struct {
	status int
	body   map[string]any
}

func (r reply) reason() string { s, _ := r.body["reason"].(string); return s }

// post chama o listener público. key nil não manda prova; cert nil não apresenta certificado.
func (f *fixture) post(path, tok string, key *ecdsa.PrivateKey, cert *tls.Certificate, body any) reply {
	f.t.Helper()
	var raw []byte
	if s, ok := body.(string); ok {
		raw = []byte(s)
	} else if body != nil {
		raw, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest("POST", f.public.URL+path, bytes.NewReader(raw))
	if raw != nil {
		req.Header.Set("content-type", "application/json")
	}
	if tok != "" {
		scheme := "Bearer "
		if key != nil {
			scheme = "DPoP "
		}
		req.Header.Set("authorization", scheme+tok)
	}
	if key != nil {
		req.Header.Set("dpop", f.proof(key, path, tok))
	}
	pool := x509.NewCertPool()
	pool.AddCert(f.public.Certificate())
	tc := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	if cert != nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 10 * time.Second}
	return do(f.t, client, req)
}

func do(t *testing.T, client *http.Client, req *http.Request) reply {
	t.Helper()
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }() // corpo de resposta de teste: nada a perder no fechamento
	raw, _ := io.ReadAll(res.Body)
	out := reply{status: res.StatusCode, body: map[string]any{}}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (f *fixture) challenge(tok string, key *ecdsa.PrivateKey) string {
	f.t.Helper()
	r := f.post("/v1/enroll/challenge", tok, key, nil, nil)
	if r.status != 200 {
		f.t.Fatalf("desafio: %d %v", r.status, r.body)
	}
	return r.body["challenge"].(string)
}

// enrollDevice faz a matrícula inteira e devolve o certificado pronto para o mTLS.
func (f *fixture) enrollDevice(sub string, dpop *ecdsa.PrivateKey, opts ...tokenOpt) (reply, *tls.Certificate) {
	f.t.Helper()
	tok := f.token(sub, opts...)
	mtls := p256()
	r := f.post("/v1/enroll", tok, dpop, nil, map[string]any{"challenge": f.challenge(tok, dpop), "csr": csrOf(f.t, mtls)})
	if r.status != 201 {
		return r, nil
	}
	der, _ := base64.StdEncoding.DecodeString(r.body["certificate"].(string))
	return r, &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: mtls}
}

func lab() enroll.EnrollmentConfig { return enroll.DefaultEnrollmentConfig().WithAllowUnattested(true) }

func TestEnrollOverHTTP(t *testing.T) {
	f := newFixture(t, lab())
	dpop := p256()
	r, cert := f.enrollDevice("alice", dpop)
	if r.status != 201 {
		t.Fatalf("matrícula: %d %v", r.status, r.body)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(f.ca.CA())
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: f.now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("o certificado não encadeia até a CA: %v", err)
	}
	id := r.body["device_id"].(string)
	d, _ := f.registry.ByID(id)
	jkt, _ := server.Thumbprint(pubJWK(dpop))
	if d == nil || d.Subject != "alice" || d.CurrentJKT != jkt || d.State != enroll.Active || d.AttestationLevel != enroll.Unattested {
		t.Fatalf("registro: %+v", d)
	}
	// renovação: certificado atual no mTLS, prova da chave do aparelho, CSR de chave nova
	tok := f.token("alice")
	if r := f.post("/v1/enroll/renew", tok, dpop, cert, map[string]any{"csr": csrOf(t, p256())}); r.status != 200 || r.body["device_id"] != id {
		t.Fatalf("renovação: %d %v", r.status, r.body)
	}
	// sem certificado no mTLS a renovação é recusada
	if r := f.post("/v1/enroll/renew", tok, dpop, nil, map[string]any{"csr": csrOf(t, p256())}); r.status != 401 || r.reason() != "CERTIFICATE_REQUIRED" {
		t.Fatalf("renovação sem certificado: %d %v", r.status, r.body)
	}
}

func TestRebindAndUserRevoke(t *testing.T) {
	f := newFixture(t, lab())
	dpop := p256()
	r, cert := f.enrollDevice("alice", dpop)
	if r.status != 201 {
		t.Fatal(r.body)
	}
	id := r.body["device_id"].(string)
	fresh := p256()
	if r := f.post("/v1/enroll/rebind", f.token("alice"), fresh, cert, nil); r.status != 200 {
		t.Fatalf("rebind: %d %v", r.status, r.body)
	}
	if r := f.post("/v1/enroll/rebind", f.token("mallory"), p256(), cert, nil); r.status != 403 || r.reason() != "USER_MISMATCH" {
		t.Fatalf("rebind de outro usuário: %d %v", r.status, r.body)
	}
	path := "/v1/devices/" + id + "/revoke"
	if r := f.post(path, f.token("alice"), fresh, nil, nil); r.status != 403 || r.reason() != "STEP_UP_REQUIRED" {
		t.Fatalf("revogação sem passo a mais: %d %v", r.status, r.body)
	}
	if r := f.post(path, f.token("mallory", stepUp), p256(), nil, nil); r.status != 404 || r.reason() != "DEVICE_UNKNOWN" {
		t.Fatalf("revogação do aparelho de outro: %d %v", r.status, r.body)
	}
	if r := f.post(path, f.token("alice", stepUp), fresh, nil, nil); r.status != 200 {
		t.Fatalf("revogação: %d %v", r.status, r.body)
	}
	if d, _ := f.registry.ByID(id); d.State != enroll.Revoked {
		t.Fatalf("estado: %s", d.State)
	}
}

// Toda chamada pública precisa de token válido, da prova DPoP e do escopo.
func TestAuthenticationIsRequired(t *testing.T) {
	f := newFixture(t, lab())
	k := p256()
	other := p256()
	tok := f.token("alice")
	expired := sign(f.idp, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"},
		map[string]any{"iss": "https://idp.example.com", "aud": "enroll", "sub": "alice", "iat": f.now.Unix() - 900, "exp": f.now.Unix() - 300, "scope": "enroll"})
	forged := sign(p256(), map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"},
		map[string]any{"iss": "https://idp.example.com", "aud": "enroll", "sub": "alice", "iat": f.now.Unix(), "exp": f.now.Unix() + 600, "scope": "enroll"})
	for name, c := range map[string]struct {
		tok    string
		key    *ecdsa.PrivateKey
		status int
		reason string
	}{
		"sem token":                             {"", nil, 401, "token.MISSING"},
		"token sem prova":                       {tok, nil, 401, "proof.MISSING"},
		"token vencido":                         {expired, k, 401, "token.INVALID"},
		"token de outra chave":                  {forged, k, 401, "token.INVALID"},
		"sem o escopo":                          {f.token("alice", noScope), k, 403, "token.SCOPE"},
		"token vinculado, prova de outra chave": {f.token("alice", boundTo(other)), k, 401, "binding.JKT_MISMATCH"},
	} {
		if r := f.post("/v1/enroll/challenge", c.tok, c.key, nil, nil); r.status != c.status || r.reason() != c.reason {
			t.Errorf("%s: %d %v", name, r.status, r.body)
		}
	}
	// prova para outro caminho, e prova repetida
	req, _ := http.NewRequest("POST", f.public.URL+"/v1/enroll/challenge", nil)
	p := f.proof(k, "/v1/enroll", tok)
	req.Header.Set("authorization", "DPoP "+tok)
	req.Header.Set("dpop", p)
	client := f.public.Client()
	if r := do(t, client, req); r.status != 401 || !strings.HasPrefix(r.reason(), "proof.") {
		t.Errorf("prova de outro caminho: %d %v", r.status, r.body)
	}
	good := f.proof(k, "/v1/enroll/challenge", tok)
	for i, want := range []int{200, 401} {
		req, _ := http.NewRequest("POST", f.public.URL+"/v1/enroll/challenge", nil)
		req.Header.Set("authorization", "DPoP "+tok)
		req.Header.Set("dpop", good)
		if r := do(t, client, req); r.status != want {
			t.Errorf("prova usada %d vez(es): %d %v", i+1, r.status, r.body)
		}
	}
}

// Token ao portador roubado, sem a chave de ninguém: sem prova DPoP não há desafio nem matrícula.
// O passo a mais tem idade. Um token com acr de segundo fator, de uma autenticação antiga, não conta.
func TestStepUpHasToBeFresh(t *testing.T) {
	f := newFixture(t, lab())
	f.srv.Config.StepUpMaxAge = 5 * time.Minute
	if r, _ := f.enrollDevice("alice", p256(), stepUp, authAt(f.now.Add(-time.Minute))); r.status != 201 {
		t.Fatalf("primeiro aparelho: %d %s", r.status, r.reason())
	}
	for name, opt := range map[string]tokenOpt{"sem auth_time": func(map[string]any) {}, "auth_time antigo": authAt(f.now.Add(-6 * time.Minute)),
		"auth_time no futuro": authAt(f.now.Add(10 * time.Minute))} {
		if r, _ := f.enrollDevice("alice", p256(), stepUp, opt); r.status != 403 || r.reason() != "STEP_UP_REQUIRED" {
			t.Errorf("%s: %d %s", name, r.status, r.reason())
		}
	}
	if r, _ := f.enrollDevice("alice", p256(), stepUp, authAt(f.now.Add(-4*time.Minute))); r.status != 201 {
		t.Errorf("passo a mais recente: %d %s", r.status, r.reason())
	}
}

// Token vinculado a um certificado só vale na conexão que apresenta esse certificado.
func TestCertificateBoundTokenNeedsItsCertificate(t *testing.T) {
	f := newFixture(t, lab())
	key := p256()
	r, cert := f.enrollDevice("alice", key)
	if r.status != 201 {
		t.Fatalf("matrícula: %d %s", r.status, r.reason())
	}
	x5t := server.X5tS256(cert.Certificate[0])
	bound := func(c map[string]any) {
		j, _ := server.Thumbprint(pubJWK(key))
		c["cnf"] = map[string]any{"jkt": j, "x5t#S256": x5t}
	}
	if r := f.post("/v1/enroll/challenge", f.token("alice", bound), key, nil, nil); r.status != 401 || r.reason() != "binding.MISSING_CERTIFICATE" {
		t.Errorf("sem o certificado: %d %s", r.status, r.reason())
	}
	_, other := f.enrollDevice("bob", p256())
	if r := f.post("/v1/enroll/challenge", f.token("alice", bound), key, other, nil); r.status != 401 || r.reason() != "binding.CERTIFICATE_MISMATCH" {
		t.Errorf("com o certificado de outro aparelho: %d %s", r.status, r.reason())
	}
	if r := f.post("/v1/enroll/challenge", f.token("alice", bound), key, cert, nil); r.status != 200 {
		t.Errorf("com o próprio certificado: %d %s", r.status, r.reason())
	}
}

func TestStolenTokenWithoutProofGetsNothing(t *testing.T) {
	f := newFixture(t, lab())
	tok := f.token("alice")
	for _, path := range []string{"/v1/enroll/challenge", "/v1/enroll", "/v1/enroll/renew", "/v1/enroll/rebind"} {
		if r := f.post(path, tok, nil, nil, map[string]any{"challenge": "x", "csr": csrOf(t, p256())}); r.status != 401 || r.reason() != "proof.MISSING" {
			t.Errorf("%s: %d %v", path, r.status, r.body)
		}
	}
}

// Token ao portador roubado, com uma chave nova do atacante, de um usuário que nunca cadastrou aparelho.
// ACHADO: com a primeira matrícula sem passo a mais (o padrão da biblioteca), o atacante cadastra o próprio aparelho.
// É a confiança no primeiro uso; WithFirstDeviceStepUp fecha, e o binário liga por padrão.
func TestStolenTokenFirstEnrollment(t *testing.T) {
	f := newFixture(t, lab())
	if r, _ := f.enrollDevice("victim", p256()); r.status != 201 {
		t.Fatalf("sem passo a mais na primeira matrícula, o padrão da biblioteca aceita: %d %v", r.status, r.body)
	}
	g := newFixture(t, lab().WithFirstDeviceStepUp(true))
	if r, _ := g.enrollDevice("victim", p256()); r.status != 403 || r.reason() != "STEP_UP_REQUIRED" {
		t.Fatalf("com o passo a mais exigido na primeira matrícula: %d %v", r.status, r.body)
	}
	if r, _ := g.enrollDevice("victim", p256(), stepUp); r.status != 201 {
		t.Fatalf("o dono, com o passo a mais: %d %v", r.status, r.body)
	}
}

// Token ao portador roubado de quem já tem aparelho ativo: recusado sem o passo a mais.
func TestStolenTokenUserWithActiveDevice(t *testing.T) {
	f := newFixture(t, lab())
	if r, _ := f.enrollDevice("victim", p256()); r.status != 201 {
		t.Fatal(r.body)
	}
	if r, _ := f.enrollDevice("victim", p256()); r.status != 403 || r.reason() != "STEP_UP_REQUIRED" {
		t.Fatalf("segundo aparelho sem passo a mais: %d %v", r.status, r.body)
	}
}

// Token ao portador roubado de quem teve o único aparelho revogado: o aparelho revogado ainda conta.
func TestStolenTokenUserWhoseOnlyDeviceWasRevoked(t *testing.T) {
	f := newFixture(t, lab())
	r, _ := f.enrollDevice("victim", p256())
	if r.status != 201 {
		t.Fatal(r.body)
	}
	id := r.body["device_id"].(string)
	req, _ := http.NewRequest("POST", f.operator.URL+"/v1/operator/devices/"+id+"/revoke", strings.NewReader(`{"actor":"ana","request_id":"chamado-1"}`))
	req.Header.Set("content-type", "application/json")
	if r := do(t, http.DefaultClient, req); r.status != 200 {
		t.Fatalf("revogação pelo operador: %d %v", r.status, r.body)
	}
	if r, _ := f.enrollDevice("victim", p256()); r.status != 403 || r.reason() != "STEP_UP_REQUIRED" {
		t.Fatalf("matrícula depois da revogação, sem passo a mais: %d %v", r.status, r.body)
	}
	if r, _ := f.enrollDevice("victim", p256(), stepUp); r.status != 201 {
		t.Fatalf("o dono, com o passo a mais: %d %v", r.status, r.body)
	}
}

func TestAttestationRules(t *testing.T) {
	// atestação obrigatória: sem evidência, recusa
	f := newFixture(t, enroll.DefaultEnrollmentConfig())
	if r, _ := f.enrollDevice("alice", p256()); r.status != 403 || r.reason() != "ATTESTATION_REQUIRED" {
		t.Fatalf("sem evidência: %d %v", r.status, r.body)
	}
	// evidência que não confere é recusada mesmo com o nível reduzido permitido
	g := newFixture(t, lab())
	k := p256()
	tok := g.token("alice")
	r := g.post("/v1/enroll", tok, k, nil, map[string]any{"challenge": g.challenge(tok, k), "csr": csrOf(t, p256()),
		"attestation": map[string]any{"format": "android-key", "data": "AAAA"}})
	if r.status != 403 || r.reason() != "ATTESTATION_INVALID" {
		t.Fatalf("evidência inválida: %d %v", r.status, r.body)
	}
	// atestação depois da matrícula: pendente até a evidência da chave instalada chegar pelo mTLS
	mtls := p256()
	r = f.post("/v1/enroll", f.token("bob"), k, nil, map[string]any{"challenge": f.challenge(f.token("bob"), k), "csr": csrOf(t, mtls),
		"deferred_format": "apple-appattest"})
	if r.status != 201 || r.body["attestation_due_at"] == nil {
		t.Fatalf("matrícula pendente: %d %v", r.status, r.body)
	}
	id := r.body["device_id"].(string)
	if d, _ := f.registry.ByID(id); d.State != enroll.PendingAttestation {
		t.Fatalf("estado: %s", d.State)
	}
	der, _ := base64.StdEncoding.DecodeString(r.body["certificate"].(string))
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: mtls}
	bad := map[string]any{"challenge": f.challenge(f.token("bob"), k), "format": "apple-appattest", "evidence": []string{b64u.EncodeToString([]byte("no"))}, "key_id": "k"}
	if r := f.post("/v1/enroll/attestation", f.token("bob"), k, cert, bad); r.status != 403 || r.reason() != "ATTESTATION_INVALID" {
		t.Fatalf("evidência recusada: %d %v", r.status, r.body)
	}
	good := map[string]any{"challenge": f.challenge(f.token("bob"), k), "format": "apple-appattest", "evidence": []string{b64u.EncodeToString([]byte("ok"))}, "key_id": "k"}
	if r := f.post("/v1/enroll/attestation", f.token("bob"), k, cert, good); r.status != 200 || r.body["state"] != "active" || r.body["attestation_level"] != "attested" {
		t.Fatalf("atestação: %d %v", r.status, r.body)
	}
}

func TestRefusalsOverHTTP(t *testing.T) {
	f := newFixture(t, lab())
	k := p256()
	tok := f.token("alice")
	enrollWith := func(key *ecdsa.PrivateKey, challenge, csr string) reply {
		return f.post("/v1/enroll", f.token("alice", stepUp), key, nil, map[string]any{"challenge": challenge, "csr": csr})
	}
	if r := enrollWith(k, "nao-existe", csrOf(t, p256())); r.status != 400 || r.reason() != "CHALLENGE_UNKNOWN" {
		t.Errorf("desafio desconhecido: %d %v", r.status, r.body)
	}
	if r := enrollWith(p256(), f.challenge(tok, k), csrOf(t, p256())); r.status != 400 || r.reason() != "CHALLENGE_KEY_MISMATCH" {
		t.Errorf("desafio de outra chave: %d %v", r.status, r.body)
	}
	if r := enrollWith(k, f.challenge(tok, k), base64.StdEncoding.EncodeToString([]byte("lixo"))); r.status != 400 || r.reason() != "BAD_CSR" {
		t.Errorf("CSR inválido: %d %v", r.status, r.body)
	}
	mtls := p256()
	if r := enrollWith(k, f.challenge(tok, k), csrOf(t, mtls)); r.status != 201 {
		t.Fatalf("matrícula: %d %v", r.status, r.body)
	}
	if r := enrollWith(k, f.challenge(tok, k), csrOf(t, p256())); r.status != 409 || r.reason() != "JKT_ALREADY_BOUND" {
		t.Errorf("mesma chave DPoP: %d %v", r.status, r.body)
	}
	k2 := p256()
	if r := enrollWith(k2, f.challenge(tok, k2), csrOf(t, mtls)); r.status != 409 || r.reason() != "KEY_REUSED" {
		t.Errorf("mesma chave mTLS: %d %v", r.status, r.body)
	}
	f.now = f.now.Add(6 * time.Minute)
	old := f.challenge(f.token("alice"), k2)
	f.now = f.now.Add(6 * time.Minute)
	if r := enrollWith(k2, old, csrOf(t, p256())); r.status != 400 || r.reason() != "CHALLENGE_EXPIRED" {
		t.Errorf("desafio vencido: %d %v", r.status, r.body)
	}
}

func TestMalformedRequests(t *testing.T) {
	f := newFixture(t, lab())
	k := p256()
	tok := f.token("alice")
	if r := f.post("/v1/enroll", tok, k, nil, `{"challenge":"a","challenge":"b","csr":"AAAA"}`); r.status != 400 || r.reason() != "request.MALFORMED" {
		t.Errorf("membro repetido: %d %v", r.status, r.body)
	}
	if r := f.post("/v1/enroll", tok, k, nil, `{"challenge":"a","csr":"`+strings.Repeat("A", MaxBody)+`"}`); r.status != 413 {
		t.Errorf("corpo grande: %d %v", r.status, r.body)
	}
	req, _ := http.NewRequest("POST", f.public.URL+"/v1/enroll", strings.NewReader(`{"challenge":"a","csr":"AAAA"}`))
	req.Header.Set("content-type", "text/plain")
	req.Header.Set("authorization", "DPoP "+tok)
	req.Header.Set("dpop", f.proof(k, "/v1/enroll", tok))
	if r := do(t, f.public.Client(), req); r.status != 415 {
		t.Errorf("tipo de conteúdo errado: %d %v", r.status, r.body)
	}
	get, _ := http.NewRequest("GET", f.public.URL+"/v1/enroll/challenge", nil)
	if r := do(t, f.public.Client(), get); r.status != 405 {
		t.Errorf("GET: %d", r.status)
	}
}

// As operações do operador não existem no listener público, e as públicas não existem no do operador.
func TestOperatorEndpointsAreNotOnThePublicListener(t *testing.T) {
	f := newFixture(t, lab())
	r, _ := f.enrollDevice("alice", p256())
	id := r.body["device_id"].(string)
	for _, action := range []string{"suspend", "resume", "revoke"} {
		path := "/v1/operator/devices/" + id + "/" + action
		if r := f.post(path, f.token("alice", stepUp), p256(), nil, map[string]any{"actor": "ana", "request_id": "r1"}); r.status != 404 {
			t.Errorf("%s no listener público: %d %v", action, r.status, r.body)
		}
	}
	if d, _ := f.registry.ByID(id); d.State != enroll.Active {
		t.Fatalf("estado mudou pelo listener público: %s", d.State)
	}
	req, _ := http.NewRequest("POST", f.operator.URL+"/v1/enroll/challenge", nil)
	if r := do(t, http.DefaultClient, req); r.status != 404 {
		t.Errorf("desafio no listener do operador: %d", r.status)
	}
	for _, c := range []struct {
		action string
		state  enroll.DeviceState
	}{{"suspend", enroll.Suspended}, {"resume", enroll.Active}, {"revoke", enroll.Revoked}} {
		req, _ := http.NewRequest("POST", f.operator.URL+"/v1/operator/devices/"+id+"/"+c.action, strings.NewReader(`{"actor":"ana","request_id":"r-`+c.action+`"}`))
		req.Header.Set("content-type", "application/json")
		if r := do(t, http.DefaultClient, req); r.status != 200 {
			t.Fatalf("%s: %d %v", c.action, r.status, r.body)
		}
		if d, _ := f.registry.ByID(id); d.State != c.state {
			t.Fatalf("%s: estado %s", c.action, d.State)
		}
	}
	bad, _ := http.NewRequest("POST", f.operator.URL+"/v1/operator/devices/"+id+"/revoke", strings.NewReader(`{"actor":"","request_id":"r"}`))
	bad.Header.Set("content-type", "application/json")
	if r := do(t, http.DefaultClient, bad); r.status != 400 {
		t.Errorf("operador sem nome: %d", r.status)
	}
}

// Dependência fora do ar é 503, nunca sucesso.
type downRegistry struct{ enroll.DeviceRegistry }

func (downRegistry) ByJKT(string) (*enroll.RegisteredDevice, error) { return nil, errors.New("fora") }
func (downRegistry) KeyUsed(string) (bool, error)                   { return false, errors.New("fora") }
func (downRegistry) BySubject(string) ([]enroll.RegisteredDevice, error) {
	return nil, errors.New("fora")
}

func TestRegistryDownIsUnavailable(t *testing.T) {
	f := newFixture(t, lab())
	clock := func() time.Time { return f.now }
	profile := pki.DefaultDeviceProfile()
	svc, err := enroll.NewEnrollmentService(enroll.Deps{Config: lab(), Clock: clock, Challenges: enroll.NewInMemoryChallengeStore(),
		Attestation: enroll.NoEnrollmentTimeAttestation{}, Issuer: enroll.NewPkiCertificateIssuer(pki.NewCheckedIssuer(f.ca, profile, clock), f.ca.CA),
		Registry: downRegistry{f.registry}, Audit: &enroll.InMemoryAuditLog{}})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Service = svc
	k := p256()
	tok := f.token("alice")
	r := f.post("/v1/enroll", tok, k, nil, map[string]any{"challenge": f.challenge(tok, k), "csr": csrOf(t, p256())})
	if r.status != 503 || r.body["error"] != "temporarily_unavailable" {
		t.Fatalf("cadastro fora: %d %v", r.status, r.body)
	}
}

// logf neutraliza quebra de linha e controle no ponto único de saída: um valor do pedido nunca forja outra linha de
// log (CodeQL go/log-injection); a linha JSON comum passa intacta.
func TestLogfOneLine(t *testing.T) {
	var got []string
	s := &Server{Log: func(l string) { got = append(got, l) }}
	s.logf(`{"event":"enroll","op":"revoke"}`)
	s.logf("{\"device_id\":\"a\nFAKE\r\x00\"}")
	if len(got) != 2 || got[0] != `{"event":"enroll","op":"revoke"}` || got[1] != `{"device_id":"a\nFAKE\r?"}` {
		t.Fatalf("logf: %q", got)
	}
}

// ST-1196: o id do aparelho vem do caminho e é conferido aqui, antes de chegar ao cadastro (e ao SQL, que
// também é parametrizado): fora do formato é 404 sem consulta.
func TestDevicePathRefusesMalformedIDs(t *testing.T) {
	const p = "/v1/operator/devices/"
	if id, action, ok := devicePath(p+"Zk3v9Qp_7sT1aBcD2eF4g/revoke", p); !ok || id != "Zk3v9Qp_7sT1aBcD2eF4g" || action != "revoke" {
		t.Fatalf("id válido recusado: %q %q %v", id, action, ok)
	}
	for _, id := range []string{"", "abc", "aaaaaaaaaaaaaaaa'--", "aaaaaaaaaaaaaaaa%27", "aaaaaaaaaaaaaaaa..", "aaaaaaaaaaaaaaaa b",
		strings.Repeat("a", 65)} {
		if _, _, ok := devicePath(p+id+"/revoke", p); ok {
			t.Errorf("id aceito: %q", id)
		}
	}
	if _, _, ok := devicePath(p+"Zk3v9Qp_7sT1aBcD2eF4g/revoke/x", p); ok {
		t.Error("caminho com sobra aceito")
	}
}
