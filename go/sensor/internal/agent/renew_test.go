// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"possessio/sensor/internal/collector"
	"possessio/sensor/internal/enroll"
)

// BK-AE09 end to end on one host: the sensor holds a certificate of the
// collector's minimal CA close to expiry; one cycle renews it over mTLS, writes
// the new file and keeps shipping with it.
// renewRig starts a collector with the minimal CA and a sensor whose
// certificate expires in three days; wrap, when given, sits in front of the
// renewal handler.
func renewRig(t *testing.T, wrap func(http.Handler) http.Handler) (*Agent, Config, string, string, *sink) {
	t.Helper()
	base := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "enroll-ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)

	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "web-01"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(3 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	cliDER, _ := x509.CreateCertificate(rand.Reader, tpl, ca, &cliKey.PublicKey, caKey)
	kd, _ := x509.MarshalPKCS8PrivateKey(cliKey)
	certPath, keyPath := filepath.Join(base, "client.crt"), filepath.Join(base, "client.key")
	writePEM(t, certPath, "CERTIFICATE", cliDER)
	writePEM(t, keyPath, "PRIVATE KEY", kd)

	d := enroll.Dir{Root: filepath.Join(base, "enroll")}
	if err := d.Init(); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(enroll.Request{ID: "web-01", Status: "approved"})
	if err := os.WriteFile(filepath.Join(base, "enroll", "enrolled", "web-01.json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	ec := &enroll.Collector{Dir: d, Now: time.Now, CA: &enroll.CA{Cert: ca, Key: caKey}}

	sensorKey := filepath.Join(base, "sensor.key")
	pub, err := Keygen(sensorKey)
	if err != nil {
		t.Fatal(err)
	}
	v := collector.NewVerifier()
	v.Register("web-01", pub)
	sk := &sink{}
	mux := http.NewServeMux()
	mux.Handle("/v1/envelopes", collector.Handler(v, sk))
	rh := ec.RenewHandler()
	if wrap != nil {
		rh = wrap(rh)
	}
	mux.Handle(enroll.RenewPath, rh)
	srvCert, _, _, srvParsed := selfSigned(t, true)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	h := sha256.Sum256(srvParsed.RawSubjectPublicKeyInfo)

	cfg := Config{SensorID: "web-01", StateDir: filepath.Join(base, "state"), KeyFile: sensorKey,
		Collector: Collector{URL: srv.URL + "/v1/envelopes", PinSHA256: hex.EncodeToString(h[:]), ClientCert: certPath, ClientKey: keyPath, Renew: true}}
	b, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(base, "sensor.json")
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := Load(cfgPath, "test", "modern")
	if err != nil {
		t.Fatal(err)
	}
	return a, cfg, cfgPath, certPath, sk
}

func TestRenewCloseToExpiry(t *testing.T) {
	a, cfg, cfgPath, certPath, sk := renewRig(t, nil)
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	nb, _ := os.ReadFile(filepath.Clean(certPath))
	blk, _ := pem.Decode(nb)
	if blk == nil {
		t.Fatal("certificate file unreadable after renewal")
	}
	nc, _ := x509.ParseCertificate(blk.Bytes)
	if time.Until(nc.NotAfter) < 20*24*time.Hour || nc.Subject.CommonName != "web-01" {
		t.Fatalf("not renewed: %v", nc.NotAfter)
	}
	if !a.certExpiry.Equal(nc.NotAfter) {
		t.Fatal("agent still uses the old certificate")
	}
	before := len(sk.got)
	if err := a.Cycle(time.Now(), false); err != nil {
		t.Fatal(err)
	}
	if len(sk.got) <= before || len(sk.errs) != 0 {
		t.Fatalf("shipping after renewal: got %d->%d errs %v", before, len(sk.got), sk.errs)
	}
	// Renew off (infrastructure CA): nothing is asked even close to expiry.
	cfg.Collector.Renew = false
	b, _ := json.Marshal(cfg)
	_ = os.WriteFile(cfgPath, b, 0o600)
	a2, err := Load(cfgPath, "test", "modern")
	if err != nil {
		t.Fatal(err)
	}
	a2.certExpiry = time.Now().Add(time.Hour)
	a2.maybeRenew(time.Now())
	if !a2.renewTried.IsZero() {
		t.Fatal("renewal tried with renew off")
	}
}

// The renewal answer goes through the strict decoder: a duplicated "cert" key
// (two readers could pick different values) is refused and the certificate
// on disk stays the same.
func TestRenewRefusesDuplicateKey(t *testing.T) {
	dup := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			var out struct {
				Cert string `json:"cert"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Cert == "" {
				http.Error(w, "rig: no certificate", http.StatusInternalServerError)
				return
			}
			// a mesma chave duas vezes, montada só com bytes do encoder JSON: {"cert":x} vira {"cert":x,"cert":x}
			one, _ := json.Marshal(out)
			twice := append(append(append(bytes.Clone(one[:len(one)-1]), ','), one[1:len(one)-1]...), '}')
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(twice)
		})
	}
	a, _, _, certPath, _ := renewRig(t, dup)
	old, _ := os.ReadFile(filepath.Clean(certPath))
	if err := a.renew(); err == nil {
		t.Fatal("renewal accepted an answer with a duplicated key")
	}
	now, _ := os.ReadFile(filepath.Clean(certPath))
	if string(now) != string(old) {
		t.Fatal("certificate replaced from an ambiguous answer")
	}
}
