// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki_test

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
)

// Protocolo do step-ca contra um servidor falso que confere o token como o step-ca.

type fakeStepCA struct {
	t           *testing.T
	srv         *httptest.Server
	prov        *ecdsa.PrivateKey
	backing     *pkitest.InMemoryIssuer
	mu          sync.Mutex
	tokens      []map[string]any
	bodies      []map[string]any
	forceStatus int
	clockNow    time.Time
}

func newFake(t *testing.T) *fakeStepCA {
	f := &fakeStepCA{t: t, prov: pkitest.EC256(), clockNow: time.Now().Truncate(time.Second)}
	f.backing = pkitest.NewInMemoryIssuer(hier.Current, func() time.Time { return f.clockNow }, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/1.0/sign", f.sign)
	mux.HandleFunc("/1.0/revoke", f.revoke)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeStepCA) issuer() *pki.StepCaIssuer {
	i, err := pki.NewStepCaIssuer(f.srv.URL, "possessio-enroll", &f.prov.PublicKey, f.prov, profile, f.srv.Client(),
		func() time.Time { return f.clockNow })
	if err != nil {
		f.t.Fatal(err)
	}
	return i
}

// verify confere o token como o provisioner JWK do step-ca: ES256 pelo kid, iss, aud, exp, jti.
func (f *fakeStepCA) verify(ott, path string) (map[string]any, string) {
	p := strings.Split(ott, ".")
	if len(p) != 3 {
		return nil, "partes"
	}
	hb, _ := base64.RawURLEncoding.DecodeString(p[0])
	header, err := jsonstrict.ParseObject(string(hb))
	if err != nil || header["alg"] != "ES256" || header["kid"] != pki.Thumbprint(&f.prov.PublicKey) || header["typ"] != "JWT" {
		return nil, "header"
	}
	raw, _ := base64.RawURLEncoding.DecodeString(p[2])
	if len(raw) != 64 {
		return nil, "tamanho da assinatura"
	}
	h := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if !ecdsa.Verify(&f.prov.PublicKey, h[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
		return nil, "assinatura"
	}
	cb, _ := base64.RawURLEncoding.DecodeString(p[1])
	claims, err := jsonstrict.ParseObject(string(cb))
	if err != nil || claims["iss"] != "possessio-enroll" || claims["aud"] != f.srv.URL+path ||
		claims["exp"] != f.clockNow.Add(pki.TokenTTL).Unix() || len(claims["jti"].(string)) != 32 {
		return nil, "claims"
	}
	f.mu.Lock()
	f.tokens = append(f.tokens, claims)
	f.mu.Unlock()
	return claims, ""
}

func (f *fakeStepCA) body(r *http.Request) map[string]any {
	b, _ := io.ReadAll(r.Body)
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return nil
	}
	f.mu.Lock()
	f.bodies = append(f.bodies, m)
	f.mu.Unlock()
	return m
}

func reply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (f *fakeStepCA) sign(w http.ResponseWriter, r *http.Request) {
	if f.forceStatus != 0 {
		reply(w, f.forceStatus, `{"status":0,"message":"no"}`)
		return
	}
	b := f.body(r)
	claims, why := f.verify(b["ott"].(string), "/1.0/sign")
	if why != "" {
		reply(w, 401, `{"message":"`+why+`"}`)
		return
	}
	csr := pki.DecodePEMAll(b["csr"].(string), "CERTIFICATE REQUEST")
	nb, _ := time.Parse(time.RFC3339, b["notBefore"].(string))
	na, _ := time.Parse(time.RFC3339, b["notAfter"].(string))
	v, err := pki.NewValidity(nb, na)
	if err != nil || len(csr) != 1 {
		reply(w, 400, `{"message":"bad"}`)
		return
	}
	c, err := f.backing.Issue(csr[0], claims["sub"].(string), v)
	if err != nil {
		reply(w, 500, `{"message":"issue"}`)
		return
	}
	crt := pki.EncodePEM("CERTIFICATE", c.Certificate.Raw)
	ca := pki.EncodePEM("CERTIFICATE", c.Issuer().Raw)
	reply(w, 201, `{"crt":`+pki.Quote(crt)+`,"ca":`+pki.Quote(ca)+`,"certChain":[`+pki.Quote(crt)+`,`+pki.Quote(ca)+`]}`)
}

func (f *fakeStepCA) revoke(w http.ResponseWriter, r *http.Request) {
	b := f.body(r)
	claims, why := f.verify(b["ott"].(string), "/1.0/revoke")
	if why != "" || b["serial"] != claims["sub"] || b["passive"] != true {
		reply(w, 401, `{"message":"token"}`)
		return
	}
	serial, _ := new(big.Int).SetString(b["serial"].(string), 10)
	code := b["reasonCode"].(int64)
	if code < 0 || code > 10 { // RFC 5280 §5.3.1: CRLReason vai de 0 a 10
		reply(w, 400, `{"message":"reasonCode"}`)
		return
	}
	if err := f.backing.Revoke(serial, pki.RevocationReason(code)); err != nil {
		reply(w, 500, `{}`)
		return
	}
	reply(w, 200, `{"status":"ok"}`)
}

func stepValidity(t *testing.T, f *fakeStepCA) pki.Validity {
	v, err := profile.Validity(f.clockNow, hier.Current.Certificate, newDetRand(3))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestStepCAIssuesWithAOneTimeTokenCarryingOnlyTheDeviceURI(t *testing.T) { // BK-A12, BK-A20
	f := newFake(t)
	v := stepValidity(t, f)
	c, err := pki.NewCheckedIssuer(f.issuer(), profile, func() time.Time { return f.clockNow }).Issue(pkitest.CSR(pkitest.EC256(), devID), devID, v)
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := profile.DeviceIDOf(c.Certificate); id != devID {
		t.Error(id)
	}
	if len(c.Chain) != 1 || !c.Chain[0].Equal(hier.Current.Certificate) {
		t.Error("cadeia sem a folha")
	}
	claims := f.tokens[0]
	if claims["sub"] != devID {
		t.Error(claims["sub"])
	}
	if sans, _ := claims["sans"].([]any); len(sans) != 1 || sans[0] != "urn:possessio:device:"+devID {
		t.Error(claims["sans"])
	}
	if f.bodies[0]["notAfter"] != v.NotAfter.UTC().Format(time.RFC3339) {
		t.Error(f.bodies[0]["notAfter"])
	}
}

func TestStepCARevokesPassivelyWithATokenForTheSerial(t *testing.T) {
	f := newFake(t)
	if err := f.issuer().Revoke(big.NewInt(123456789), pki.KeyCompromise); err != nil {
		t.Fatal(err)
	}
	if f.tokens[0]["sub"] != "123456789" || len(f.backing.Revoked()) != 1 || f.backing.Revoked()[0].Reason != pki.KeyCompromise {
		t.Error(f.tokens)
	}
}

func TestStepCAEachTokenIsUnique(t *testing.T) {
	f := newFake(t)
	i := f.issuer()
	for range 2 {
		if err := i.Revoke(big.NewInt(1), pki.Unspecified); err != nil {
			t.Fatal(err)
		}
	}
	if f.tokens[0]["jti"] == f.tokens[1]["jti"] {
		t.Error("jti repetido")
	}
}

func TestStepCARefusalAndOutageAreTyped(t *testing.T) {
	f := newFake(t)
	v := stepValidity(t, f)
	f.forceStatus = 403
	if _, err := f.issuer().Issue(pkitest.CSR(pkitest.EC256(), devID), devID, v); reason(err) != pki.Refused {
		t.Error(err)
	}
	f.forceStatus = 503
	if _, err := f.issuer().Issue(pkitest.CSR(pkitest.EC256(), devID), devID, v); reason(err) != pki.CAUnavailable {
		t.Error(err)
	}
	f.srv.Close()
	if _, err := f.issuer().Issue(pkitest.CSR(pkitest.EC256(), devID), devID, v); reason(err) != pki.CAUnavailable {
		t.Error(err)
	}
}

func TestStepCAInvalidDeviceIDIsRefusedLocally(t *testing.T) {
	f := newFake(t)
	if _, err := f.issuer().Issue(pkitest.CSR(pkitest.EC256(), devID), "maria@example.com", stepValidity(t, f)); reason(err) != pki.InvalidRequest {
		t.Error(err)
	}
	if len(f.tokens) != 0 {
		t.Error("token emitido")
	}
}

func TestStepCAResponseIsParsedStrictly(t *testing.T) { // nunca encoding/json em entrada de segurança
	for _, body := range []string{`{"crt":"x","crt":"y"}`, `{"crt":1}`, `not json`, `{"crt":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reply(w, 201, body) }))
		k := pkitest.EC256()
		i, err := pki.NewStepCaIssuer(srv.URL, "p", &k.PublicKey, k, profile, srv.Client(), time.Now)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := pki.NewValidity(now, now.Add(day))
		if _, err := i.Issue(pkitest.CSR(pkitest.EC256(), devID), devID, v); reason(err) != pki.CAUnavailable {
			t.Errorf("%s: %v", body, err)
		}
		srv.Close()
	}
}

func TestStepCARawSignatureHandlesShortAndPaddedIntegers(t *testing.T) {
	raw, err := pki.RawSignature(append([]byte{0x30, 0x26, 0x02, 0x01, 0x01, 0x02, 0x21, 0x00, 0x80}, make([]byte, 31)...))
	if err != nil || raw[31] != 1 || raw[32] != 0x80 {
		t.Error(raw, err)
	}
}

func TestStepCAConfigHasOneProvisionerTheDeviceTemplateAndCRLOff(t *testing.T) { // BK-A20, BK-A23
	k := pkitest.EC256()
	cfg, err := jsonstrict.ParseObject(pki.CaJSONFragment(&k.PublicKey, profile))
	if err != nil {
		t.Fatal(err)
	}
	if crl := cfg["crl"].(map[string]any); len(crl) != 1 || crl["enabled"] != false {
		t.Error(crl)
	}
	provs := cfg["authority"].(map[string]any)["provisioners"].([]any)
	if len(provs) != 1 {
		t.Fatal(provs)
	}
	p := provs[0].(map[string]any)
	claims := p["claims"].(map[string]any)
	key := p["key"].(map[string]any)
	if p["type"] != "JWK" || p["name"] != "possessio-enroll" || claims["maxTLSCertDuration"] != "792h0m0s" ||
		claims["defaultTLSCertDuration"] != "720h0m0s" || claims["disableRenewal"] != true {
		t.Error(p)
	}
	if _, ok := key["d"]; ok || key["kid"] != pki.Thumbprint(&k.PublicKey) {
		t.Error("só a chave pública")
	}
	if !strings.Contains(pki.StepCaTemplate, `"extKeyUsage": ["clientAuth"]`) {
		t.Error(pki.StepCaTemplate)
	}
}
