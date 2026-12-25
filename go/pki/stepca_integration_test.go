// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build stepcaint

package pki_test

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
)

// Contra um step-ca de verdade. Só com a tag stepcaint e POSSESSIO_STEP_CA apontando para o binário step-ca; sem
// ele, falha em vez de passar em branco:
//
//	POSSESSIO_STEP_CA=$(command -v step-ca) go test -tags stepcaint -run StepCA ./pki/

type runningCA struct {
	url    string
	http   *http.Client
	pki    pkitest.Hierarchy
	enroll *ecdsa.PrivateKey
}

func (r runningCA) issuer(t *testing.T, key *ecdsa.PrivateKey) *pki.StepCaIssuer {
	i, err := pki.NewStepCaIssuer(r.url, pki.StepCaProvisioner, &key.PublicKey, key, profile, r.http, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func quote(s string) string { return pki.Quote(s) }

func startStepCA(t *testing.T, caCRL bool) runningCA {
	bin := os.Getenv("POSSESSIO_STEP_CA")
	if bin == "" {
		t.Fatal("POSSESSIO_STEP_CA não definido")
	}
	if _, err := exec.LookPath(bin); err != nil { // LookPath confere que o caminho existe e é executável
		t.Fatal("POSSESSIO_STEP_CA não é executável")
	}
	at := time.Now()
	h := pkitest.NewHierarchy(at, 365*24*time.Hour)
	enroll := pkitest.EC256()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, err := x509.MarshalPKCS8PrivateKey(h.Current.Key)
	if err != nil {
		t.Fatal(err)
	}
	root := write("root.pem", pki.EncodePEM("CERTIFICATE", h.Root.Certificate.Raw))
	crt := write("int.pem", pki.EncodePEM("CERTIFICATE", h.Current.Certificate.Raw))
	keyPath := write("int.key", pki.EncodePEM("PRIVATE KEY", key))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	frag := pki.CaJSONFragment(&enroll.PublicKey, profile)
	if caCRL {
		frag = strings.Replace(frag, `"crl":{"enabled":false}`, `"crl":{"enabled":true,"generateOnRevoke":true,"cacheDuration":"24h0m0s"}`, 1)
	}
	cfg := `{"root":` + quote(root) + `,"crt":` + quote(crt) + `,"key":` + quote(keyPath) + `,"address":` + quote("127.0.0.1:"+strconv.Itoa(port)) +
		`,"dnsNames":["localhost"],"db":{"type":"badgerv2","dataSource":` + quote(filepath.Join(dir, "db")) + `},` + frag[1:]
	cfgPath := write("ca.json", cfg)
	logf, err := os.Create(filepath.Clean(filepath.Join(dir, "step-ca.log")))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, cfgPath)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = logf.Close() })
	pool := x509.NewCertPool()
	pool.AddCert(h.Root.Certificate)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	url := "https://localhost:" + strconv.Itoa(port)
	for range 100 {
		if resp, err := client.Get(url + "/health"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return runningCA{url, client, h, enroll}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	b, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, "step-ca.log")))
	t.Fatalf("step-ca não subiu: %s", b)
	return runningCA{}
}

func liveValidity(t *testing.T, ca runningCA) pki.Validity {
	v, err := profile.Validity(time.Now(), ca.pki.Current.Certificate, newDetRand(7))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestStepCAIssuesADeviceCertificateThatPassesTheProfile(t *testing.T) { // BK-A12, BK-A17, BK-A20
	ca := startStepCA(t, false)
	c, err := pki.NewCheckedIssuer(ca.issuer(t, ca.enroll), profile, time.Now).Issue(pkitest.CSR(pkitest.EC256(), devID), devID, liveValidity(t, ca))
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := profile.DeviceIDOf(c.Certificate); id != devID || !c.Issuer().Equal(ca.pki.Current.Certificate) {
		t.Error(id)
	}
	found := false
	for _, e := range c.Certificate.Extensions {
		found = found || e.Id.String() == pki.StepProvisionerExtension
	}
	if !found {
		t.Error("extensão do provisioner")
	}
	if err := ca.issuer(t, ca.enroll).Revoke(c.Certificate.SerialNumber, pki.KeyCompromise); err != nil {
		t.Fatal(err)
	}
}

func TestStepCACSRAskingForAnotherNameStillGetsOnlyTheDeviceIdentity(t *testing.T) { // BK-A12
	ca := startStepCA(t, false)
	v := liveValidity(t, ca)
	// CN vazio: o step-ca aceita e o template põe CN=<device_id> e só a URI
	c, err := pki.NewCheckedIssuer(ca.issuer(t, ca.enroll), profile, time.Now).Issue(pkitest.CSR(pkitest.EC256(), ""), devID, v)
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := profile.DeviceIDOf(c.Certificate); id != devID {
		t.Error(id)
	}
	// CN com nome de pessoa: o step-ca recusa
	if _, err := ca.issuer(t, ca.enroll).Issue(pkitest.CSR(pkitest.EC256(), "Maria Silva"), devID, v); reason(err) != pki.Refused {
		t.Error(err)
	}
}

func TestStepCAOnlyTheEnrollmentKeyCanIssue(t *testing.T) { // BK-A20
	ca := startStepCA(t, false)
	if _, err := ca.issuer(t, pkitest.EC256()).Issue(pkitest.CSR(pkitest.EC256(), devID), devID, liveValidity(t, ca)); reason(err) != pki.Refused {
		t.Error(err)
	}
}

func TestStepCAOwnCRLHasIDPAndPossessioCRLDoesNot(t *testing.T) { // BK-A23, critério 4
	ca := startStepCA(t, true)
	c, err := ca.issuer(t, ca.enroll).Issue(pkitest.CSR(pkitest.EC256(), devID), devID, liveValidity(t, ca))
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.issuer(t, ca.enroll).Revoke(c.Certificate.SerialNumber, pki.KeyCompromise); err != nil {
		t.Fatal(err)
	}
	resp, err := ca.http.Get(ca.url + "/1.0/crl")
	if err != nil {
		t.Fatal(err)
	}
	stepCRL, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tr := []*x509.Certificate{ca.pki.Current.Certificate}
	var codes []string
	for _, f := range pki.InspectCRL(stepCRL, tr, time.Now()) {
		codes = append(codes, f.Code)
	}
	if !slices.Contains(codes, "IDP_PRESENT") {
		t.Errorf("a CRL do step-ca devia ter IDP: %v", codes)
	}
	na := c.Certificate.NotAfter
	ours, err := pki.BuildCRL(ca.pki.Current.Signer(), big.NewInt(1), time.Now(), time.Now().Add(24*time.Hour),
		[]pki.RevokedEntry{{Serial: c.Certificate.SerialNumber, RevokedAt: time.Now().Add(-5 * time.Second), Reason: pki.KeyCompromise, NotAfter: &na}})
	if err != nil {
		t.Fatal(err)
	}
	if f := pki.InspectCRL(ours, tr, time.Now()); len(f) != 0 {
		t.Error(f)
	}
	for _, crl := range [][]byte{stepCRL, ours} {
		l, err := x509.ParseRevocationList(crl)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(l.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(c.Certificate.SerialNumber) == 0 }) {
			t.Error("revogado ausente")
		}
	}
}
