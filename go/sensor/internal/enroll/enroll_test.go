// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type rig struct {
	dir  Dir
	col  *Collector
	h    http.Handler
	reg  map[string]ed25519.PublicKey
	logs []map[string]interface{}
	now  time.Time
}

func newRig(t *testing.T, withCA bool) *rig {
	r := &rig{dir: Dir{Root: t.TempDir()}, reg: map[string]ed25519.PublicKey{}, now: time.Unix(1_800_000_000, 0)}
	if err := r.dir.Init(); err != nil {
		t.Fatal(err)
	}
	r.col = &Collector{Dir: r.dir, Now: func() time.Time { return r.now },
		Register: func(id string, pub ed25519.PublicKey) error { r.reg[id] = pub; return nil },
		Log:      func(v map[string]interface{}) { r.logs = append(r.logs, v) }}
	if withCA {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "infra-ca"}, NotBefore: r.now.Add(-time.Hour),
			NotAfter: r.now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		c, _ := x509.ParseCertificate(der)
		r.col.CA = &CA{Cert: c, Key: k}
	}
	r.h = r.col.Handler()
	return r
}

func (r *rig) post(t *testing.T, body map[string]interface{}) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	rr := httptest.NewRecorder()
	r.h.ServeHTTP(rr, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(b)))
	return rr
}

func csr(t *testing.T) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "web-01"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// The whole path: code from the console, request from the sensor, approval,
// key registered and a short-lived client certificate issued.
func TestEnrollmentWithApproval(t *testing.T) {
	r := newRig(t, true)
	code, err := NewCode()
	if err != nil || !codeRe.MatchString(code) {
		t.Fatalf("code %q %v", code, err)
	}
	if err := r.dir.WriteCode(code, Code{Expires: r.now.Add(30 * time.Minute).Unix(), By: "operador"}); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	body := map[string]interface{}{"code": code, "id": "web-01", "pub": base64.StdEncoding.EncodeToString(pub), "csr": csr(t), "os": "linux", "arch": "amd64"}
	if rr := r.post(t, body); rr.Code != http.StatusAccepted {
		t.Fatalf("request %d %s", rr.Code, rr.Body)
	}
	if rr := r.post(t, body); rr.Code != http.StatusAccepted {
		t.Fatalf("the same request again must stay pending: %d", rr.Code)
	}
	other := map[string]interface{}{"code": code, "id": "web-09", "pub": body["pub"]}
	if rr := r.post(t, other); rr.Code != http.StatusForbidden {
		t.Fatalf("code reused for another server: %d", rr.Code)
	}
	pend, _ := r.dir.Pending()
	if len(pend) != 1 || pend[0].ID != "web-01" || len(r.reg) != 0 {
		t.Fatalf("pending %+v reg %v", pend, r.reg)
	}
	status := func() map[string]string {
		rr := httptest.NewRecorder()
		r.h.ServeHTTP(rr, httptest.NewRequest("GET", "/v1/enroll?id=web-01&code="+code, nil))
		var v map[string]string
		_ = json.Unmarshal(rr.Body.Bytes(), &v)
		return v
	}
	if s := status(); s["status"] != "pending" {
		t.Fatalf("status %v", s)
	}
	r.col.Apply() // nothing decided yet
	if len(r.reg) != 0 {
		t.Fatal("registered without approval")
	}
	if err := r.dir.Decide("web-01", "operador", true); err != nil {
		t.Fatal(err)
	}
	r.col.Apply()
	if !bytes.Equal(r.reg["web-01"], pub) {
		t.Fatalf("key not registered: %v", r.reg)
	}
	s := status()
	blk, _ := pem.Decode([]byte(s["cert"]))
	if s["status"] != "approved" || blk == nil {
		t.Fatalf("status %v", s)
	}
	c, _ := x509.ParseCertificate(blk.Bytes)
	if c.Subject.CommonName != "web-01" || c.NotAfter.Sub(r.now) > CertTTL || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("cert %+v", c)
	}
	if rr := httptest.NewRecorder(); true {
		r.h.ServeHTTP(rr, httptest.NewRequest("GET", "/v1/enroll?id=web-01&code=AAAA-BBBB-CCCC-DDDD-EEEE-FFFFFF", nil))
		if rr.Code != http.StatusNotFound {
			t.Fatalf("status with another code: %d", rr.Code)
		}
	}
}

func TestEnrollmentRefusals(t *testing.T) {
	r := newRig(t, false)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	ok := func(code, id string) map[string]interface{} {
		return map[string]interface{}{"code": code, "id": id, "pub": base64.StdEncoding.EncodeToString(pub)}
	}
	code, _ := NewCode()
	if rr := r.post(t, ok(code, "web-01")); rr.Code != http.StatusForbidden {
		t.Fatalf("unknown code: %d", rr.Code)
	}
	if err := r.dir.WriteCode(code, Code{Expires: r.now.Add(-time.Second).Unix()}); err != nil {
		t.Fatal(err)
	}
	if rr := r.post(t, ok(code, "web-01")); rr.Code != http.StatusForbidden {
		t.Fatalf("expired code: %d", rr.Code)
	}
	if rr := r.post(t, ok(code, "../x")); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad id: %d", rr.Code)
	}
	if rr := r.post(t, map[string]interface{}{"code": code, "id": "w", "pub": "AAAA"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad key: %d", rr.Code)
	}
	// A refusal drops the request; a decision with another fingerprint is ignored.
	code2, _ := NewCode()
	_ = r.dir.WriteCode(code2, Code{Expires: r.now.Add(time.Hour).Unix()})
	if rr := r.post(t, ok(code2, "web-02")); rr.Code != http.StatusAccepted {
		t.Fatalf("request: %d", rr.Code)
	}
	if err := os.WriteFile(filepath.Join(r.dir.Root, "approved", "web-02.json"), []byte(`{"by":"x","fingerprint":"0000"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.col.Apply()
	if len(r.reg) != 0 {
		t.Fatal("approval for another key accepted")
	}
	_ = r.dir.Decide("web-02", "operador", false)
	r.col.Apply()
	if p, _ := r.dir.Pending(); len(p) != 0 {
		t.Fatalf("refused still pending: %+v", p)
	}
	var seen bool
	for _, l := range r.logs {
		if l["event"] == "enroll_refused" {
			seen = true
		}
	}
	if !seen || strings.Contains(r.dir.Root, "..") {
		t.Fatalf("logs %v", r.logs)
	}
}
