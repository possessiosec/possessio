// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// enrolled runs the real enrollment for id with key k and returns the issued certificate.
func enrolled(t *testing.T, r *rig, id string, k *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	code, _ := NewCode()
	if err := r.dir.WriteCode(code, Code{Expires: r.now.Add(30 * time.Minute).Unix(), By: "admin"}); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: id}}, k)
	if rr := r.post(t, map[string]interface{}{"code": code, "id": id, "pub": base64.StdEncoding.EncodeToString(pub), "csr": base64.StdEncoding.EncodeToString(der)}); rr.Code != http.StatusAccepted {
		t.Fatalf("request %d", rr.Code)
	}
	if err := r.dir.Decide(id, "admin", true); err != nil {
		t.Fatal(err)
	}
	r.col.Apply()
	var req Request
	if err := r.dir.readRecord("enrolled", id+".json", &req); err != nil || req.Cert == "" {
		t.Fatalf("not enrolled: %v", err)
	}
	c, err := ParseCertPEM(req.Cert)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func renewReq(t *testing.T, r *rig, leaf *x509.Certificate, k *ecdsa.PrivateKey) *httptest.ResponseRecorder {
	t.Helper()
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored"}}, k)
	b, _ := json.Marshal(map[string]string{"csr": base64.StdEncoding.EncodeToString(der)})
	req := httptest.NewRequest("POST", RenewPath, bytes.NewReader(b))
	if leaf != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	}
	rr := httptest.NewRecorder()
	r.col.RenewHandler().ServeHTTP(rr, req)
	return rr
}

// BK-AE09, ST-1080, ST-1081: an enrolled sensor renews its own certificate, for its own key and
// id, only inside the last 15 days, only while still enrolled, and only with a
// certificate of this collector's CA.
func TestRenew(t *testing.T) {
	r := newRig(t, true)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := enrolled(t, r, "web-01", k)

	if rr := renewReq(t, r, leaf, k); rr.Code != http.StatusConflict {
		t.Fatalf("renew 30 days early: %d %s", rr.Code, rr.Body)
	}
	r.now = r.now.Add(CertTTL - 10*24*time.Hour)
	rr := renewReq(t, r, leaf, k)
	if rr.Code != http.StatusOK {
		t.Fatalf("renew inside the window: %d %s", rr.Code, rr.Body)
	}
	var out map[string]string
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	nc, err := ParseCertPEM(out["cert"])
	if err != nil || nc.Subject.CommonName != "web-01" || !nc.NotAfter.After(leaf.NotAfter) || !samePub(nc.PublicKey, &k.PublicKey) {
		t.Fatalf("new cert %v %+v", err, nc)
	}
	var req Request
	_ = r.dir.readRecord("enrolled", "web-01.json", &req)
	if req.Cert != out["cert"] {
		t.Fatal("enrolled record not updated")
	}

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if rr := renewReq(t, r, leaf, other); rr.Code != http.StatusForbidden {
		t.Fatalf("renew for another key: %d", rr.Code)
	}
	if rr := renewReq(t, r, nil, k); rr.Code != http.StatusForbidden {
		t.Fatalf("renew without a certificate: %d", rr.Code)
	}
	// a certificate from another CA (the infrastructure CA, say) does not renew here
	ok, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "web-01"}, NotBefore: r.now.Add(-time.Hour), NotAfter: r.now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	oder, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &ok.PublicKey, ok)
	foreign, _ := x509.ParseCertificate(oder)
	if rr := renewReq(t, r, foreign, ok); rr.Code != http.StatusForbidden {
		t.Fatalf("renew with a foreign certificate: %d", rr.Code)
	}
	// removed from enrolled: no renewal
	if err := os.Remove(r.dir.path("enrolled", "web-01.json")); err != nil {
		t.Fatal(err)
	}
	if rr := renewReq(t, r, leaf, k); rr.Code != http.StatusForbidden {
		t.Fatalf("renew after removal: %d", rr.Code)
	}
	// without a minimal CA there is nothing to renew
	if rr := renewReq(t, newRig(t, false), nc, k); rr.Code != http.StatusForbidden {
		t.Fatalf("renew without CA: %d", rr.Code)
	}
}
