// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package internalapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

var now = time.Unix(1_800_000_000, 0)

var key = []byte("0123456789abcdef0123456789abcdef")

type fakeGate struct {
	cfg  *gate.Config
	reg  gate.Registry
	mu   sync.Mutex
	seen []gate.Observation
}

func (f *fakeGate) Config() *gate.Config    { return f.cfg }
func (f *fakeGate) Registry() gate.Registry { return f.reg }
func (f *fakeGate) AssertionJWKS() string   { return `{"keys":[{"kty":"EC","kid":"gate-1"}]}` }
func (f *fakeGate) Observe(o gate.Observation) {
	f.mu.Lock()
	f.seen = append(f.seen, o)
	f.mu.Unlock()
}

type downRegistry struct{ gate.MemoryRegistry }

func (*downRegistry) FindByJKT(string) (*server.DeviceRecord, error) { return nil, gate.ErrUnavailable }

func str(s string) *string { return &s }

func fixture(t *testing.T) (*Server, *fakeGate) {
	t.Helper()
	cfg, err := gate.ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},
"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},"defaultOrigin":"https://api.example.com","routes":[],
"deviceBindingKeys":[{"kid":"k1","secret":"`+base64.RawURLEncoding.EncodeToString(key)+`"}]}`, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg := &gate.MemoryRegistry{Devices: []*server.DeviceRecord{
		{DeviceID: "device-1", Subject: "user-1", RegisteredJKTs: []string{"jkt-1"}, CertificateX5t: str("x5t-1"), Active: true},
		{DeviceID: "device-2", Subject: "user-1", RegisteredJKTs: []string{"jkt-2"}, Active: false},
	}}
	f := &fakeGate{cfg: cfg, reg: reg}
	return &Server{Gate: f, Clock: func() time.Time { return now }}, f
}

func sign(t int64, body string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strconv.FormatInt(t, 10) + "." + body))
	return "t=" + strconv.FormatInt(t, 10) + ",kid=k1,v1=" + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func call(s *Server, method, path, body, sig string, state *tls.ConnectionState) (int, string, http.Header) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if sig != "" {
		r.Header.Set("Possessio-Signature", sig)
	}
	r.TLS = state
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String(), w.Header()
}

func binding(s *Server, body, sig string) string {
	code, out, _ := call(s, "POST", "/v1/device-binding", body, sig, nil)
	return strconv.Itoa(code) + " " + out
}

// BK-I24, BK-I43, ST-570, ST-571: o mesmo contrato que o possessio-keycloak espera.
func TestDeviceBindingForTheIdP(t *testing.T) {
	s, f := fixture(t)
	ts := now.Unix()
	cases := map[string]string{
		`{"sub":"user-1","jkt":"jkt-1","client_id":"app"}`:                        `200 {"status":"registered","device_id":"device-1"}`,
		`{"sub":"user-1","jkt":"jkt-1","client_id":"app","x5t#S256":null}`:        `200 {"status":"registered","device_id":"device-1"}`,
		`{"sub":"user-1","jkt":"jkt-1","client_id":"app","x5t#S256":"x5t-1"}`:     `200 {"status":"registered","device_id":"device-1"}`,
		`{"sub":"user-1","jkt":"jkt-1","client_id":"app","x5t#S256":"x5t-other"}`: `200 {"status":"mismatch","device_id":"device-1"}`,
		`{"sub":"user-2","jkt":"jkt-1","client_id":"app"}`:                        `200 {"status":"mismatch"}`,
		`{"sub":"user-1","jkt":"jkt-2","client_id":"app"}`:                        `200 {"status":"revoked","device_id":"device-2"}`,
		`{"sub":"user-1","jkt":"jkt-2","client_id":"app","x5t#S256":"x"}`:         `200 {"status":"revoked","device_id":"device-2"}`,
		`{"sub":"user-1","jkt":"jkt-9","client_id":"app"}`:                        `200 {"status":"unregistered"}`,
	}
	for body, want := range cases {
		if got := binding(s, body, sign(ts, body)); got != want {
			t.Fatalf("%s: %s, esperava %s", body, got, want)
		}
	}
	if len(f.seen) != len(cases) || *f.seen[0].RouteID != "idp:/token" || !strings.HasPrefix(*f.seen[0].Outcome, "device-binding:") {
		t.Fatalf("observações: %d", len(f.seen))
	}
	reg := `{"sub":"user-1","jkt":"jkt-1","client_id":"app"}`
	refused := map[string]string{
		"sem assinatura nem mTLS":     "",
		"t fora de 60 s":              sign(ts-61, reg),
		"t no futuro":                 sign(ts+61, reg),
		"corpo diferente":             sign(ts, reg+" "),
		"kid desconhecido":            strings.Replace(sign(ts, reg), "kid=k1", "kid=k9", 1),
		"parte repetida":              sign(ts, reg) + ",t=" + strconv.FormatInt(ts, 10),
		"formato com ponto e vírgula": strings.ReplaceAll(sign(ts, reg), ",", ";"),
	}
	for why, sig := range refused {
		if got := binding(s, reg, sig); !strings.HasPrefix(got, "401") {
			t.Fatalf("%s: %s", why, got)
		}
	}
	if got := binding(s, reg, sign(ts-60, reg)); !strings.HasPrefix(got, "200") {
		t.Fatalf("t no limite de 60 s: %s", got)
	}
	for _, bad := range []string{`{"sub":1}`, `not json`, `{"sub":"u","jkt":"j"}`, `{"sub":"u","jkt":"j","client_id":"c","x5t#S256":1}`} {
		if got := binding(s, bad, sign(ts, bad)); !strings.HasPrefix(got, "400") {
			t.Fatalf("%s: %s", bad, got)
		}
	}
	big := strings.Repeat("x", MaxBody+1)
	if got := binding(s, big, sign(ts, big)); !strings.HasPrefix(got, "400") {
		t.Fatalf("corpo grande: %s", got)
	}
	if code, _, _ := call(s, "GET", "/v1/device-binding", "", "", nil); code != 405 {
		t.Fatal(code)
	}
}

func TestDeviceBindingRegistryDownIs503(t *testing.T) {
	s, f := fixture(t)
	f.reg = &downRegistry{}
	body := `{"sub":"user-1","jkt":"jkt-1","client_id":"app"}`
	if got := binding(s, body, sign(now.Unix(), body)); !strings.HasPrefix(got, `503 {"error":"temporarily_unavailable","reason":"unavailable.REGISTRY"}`) {
		t.Fatal(got)
	}
	if len(f.seen) != 0 {
		t.Fatal("observação com o cadastro fora do ar")
	}
}

// As chaves acompanham a configuração em uso (recarga do arquivo).
func TestDeviceBindingKeysFollowConfig(t *testing.T) {
	s, f := fixture(t)
	body := `{"sub":"user-1","jkt":"jkt-1","client_id":"app"}`
	f.cfg = &gate.Config{DeviceBindingKeys: map[string][]byte{}}
	if got := binding(s, body, sign(now.Unix(), body)); !strings.HasPrefix(got, "401") {
		t.Fatalf("chave retirada ainda aceita: %s", got)
	}
}

func leaf(t *testing.T, uri string) *x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(uri)
	tpl := &x509.Certificate{SerialNumber: big1(), URIs: []*url.URL{u}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestDeviceBindingByMutualTLSNeedsAMappedVerifiedCaller(t *testing.T) {
	s, _ := fixture(t)
	s.Callers = core.Callers{TLS: map[string]string{"spiffe://example.com/keycloak": "keycloak"}}
	body := `{"sub":"user-1","jkt":"jkt-1","client_id":"app"}`
	ok := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf(t, "spiffe://example.com/keycloak")}}}
	if code, out, _ := call(s, "POST", "/v1/device-binding", body, "", ok); code != 200 || !strings.Contains(out, "registered") {
		t.Fatal(code, out)
	}
	other := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf(t, "spiffe://example.com/other")}}}
	unverified := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf(t, "spiffe://example.com/keycloak")}}
	for _, st := range []*tls.ConnectionState{other, unverified, {}} {
		if code, _, _ := call(s, "POST", "/v1/device-binding", body, "", st); code != 401 {
			t.Fatal(code)
		}
	}
}

// ST-574: só a chave pública, só no listener interno.
func TestJWKSOnInternalListener(t *testing.T) {
	s, _ := fixture(t)
	code, out, h := call(s, "GET", "/v1/jwks", "", "", nil)
	if code != 200 || !strings.Contains(out, `"kid":"gate-1"`) || h.Get("cache-control") != "max-age=60" || h.Get("content-type") != "application/json" {
		t.Fatal(code, out, h)
	}
	if code, _, _ := call(s, "POST", "/v1/jwks", "", "", nil); code != 405 {
		t.Fatal(code)
	}
	if code, _, _ := call(s, "GET", "/v1/check", "", "", nil); code != 404 {
		t.Fatal("o listener interno não decide", code)
	}
}

func TestSignatureOKRefusesMalformed(t *testing.T) {
	keys := map[string][]byte{"k1": key}
	for _, h := range []string{"", "v1=abc", "t=1,kid=k1", "t=x,kid=k1,v1=abc", "=1,kid=k1,v1=a", "t=1,kid=k1,v1=@@"} {
		if SignatureOK(h, []byte("{}"), keys, now) {
			t.Fatal(h)
		}
	}
}

func big1() *big.Int { return big.NewInt(1) }
