// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/cpsync"
)

const gateCfg = `{"gate":{"issuer":"https://gate.internal.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"defaultOrigin":"https://api.example.com","routes":[{"id":"pix","match":"/pix/**","require":"dpop+device"}]}`

const floor = `{"roots":[{"kty":"EC","crv":"P-256","x":"sV_cCkow1ENz4F4SEIHHy73rd8fIHmAD4bKIZgtdhbw","y":"GRsNNshxWb8T-X0lXG-aS8MZ5XCjtKlVoDrNTyjO7IU"}]}`

func writePEM(t *testing.T, path, typ string, der []byte) {
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func certFiles(t *testing.T, dir string, orgs []string) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "infra"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "gate-01", Organization: orgs},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	parent, _ := x509.ParseCertificate(caDER)
	der, _ := x509.CreateCertificate(rand.Reader, leaf, parent, &k.PublicKey, caKey)
	kd, _ := x509.MarshalECPrivateKey(k)
	writePEM(t, filepath.Join(dir, "ca.pem"), "CERTIFICATE", caDER)
	writePEM(t, filepath.Join(dir, "gate.crt"), "CERTIFICATE", der)
	writePEM(t, filepath.Join(dir, "gate.key"), "EC PRIVATE KEY", kd)
}

func syncFile(t *testing.T, dir, body string) string {
	p := filepath.Join(dir, "sync.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func enabled(dir string) string {
	return `{"enabled":true,"url":"https://cp.example.com/v1/bundle","certFile":"` + dir + `/gate.crt","keyFile":"` + dir + `/gate.key",
"serverCaFile":"` + dir + `/ca.pem","stateDir":"` + dir + `/state","floor":` + floor + `}`
}

func TestSyncOffByDefault(t *testing.T) {
	if s, err := loadSync("", gateCfg, time.Now()); s != nil || err != nil {
		t.Fatal("sem POSSESSIO_SYNC_CONFIG o sync liga")
	}
	dir := t.TempDir()
	if s, err := loadSync(syncFile(t, dir, `{"enabled":false}`), gateCfg, time.Now()); s != nil || err != nil {
		t.Fatal("enabled false liga o sync")
	}
	if s, err := loadSync(syncFile(t, dir, `{}`), gateCfg, time.Now()); s != nil || err != nil {
		t.Fatal("arquivo sem enabled liga o sync")
	}
}

func TestSyncOrgComesFromCertificate(t *testing.T) {
	dir := t.TempDir()
	certFiles(t, dir, []string{"acme"})
	s, err := loadSync(syncFile(t, dir, enabled(dir)), gateCfg, time.Now())
	if err != nil || s == nil {
		t.Fatal(err)
	}
	if s.fetcher.Org() != "acme" || s.floor.Org != "acme" || s.telemetry != nil || s.baseline.Version != 0 || len(s.baseline.Policy.Routes) != 1 {
		t.Fatalf("%+v", s)
	}
	certFiles(t, dir, nil)
	if _, err := loadSync(syncFile(t, dir, enabled(dir)), gateCfg, time.Now()); err == nil || !strings.Contains(err.Error(), "organização") {
		t.Fatalf("certificado sem org: %v", err)
	}
}

// A CA do control plane é lida pela raiz do próprio diretório: lê o arquivo declarado, recusa caminho relativo ou sujo
// e não segue link simbólico para fora do diretório.
func TestSyncReadsServerCAInsideItsDirectory(t *testing.T) {
	dir := t.TempDir()
	certFiles(t, dir, []string{"acme"})
	want := readUnder(t, dir, "ca.pem")
	got, err := readInDir(filepath.Join(dir, "ca.pem"))
	if err != nil || string(got) != string(want) {
		t.Fatalf("CA lida diferente: %v", err)
	}
	for _, p := range []string{"ca.pem", dir + "/x/../ca.pem", dir + "//ca.pem"} {
		if _, err := readInDir(p); err == nil {
			t.Fatalf("%q aceito", p)
		}
	}
	outside := t.TempDir()
	certFiles(t, outside, []string{"acme"})
	inner := filepath.Join(dir, "inner")
	if err := os.Mkdir(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "ca.pem"), filepath.Join(inner, "ca.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := readInDir(filepath.Join(inner, "ca.pem")); err == nil {
		t.Fatal("link simbólico para fora do diretório da CA foi seguido")
	}
	// o caminho inteiro do sync: com a CA trocada por um link para fora, o sync não sobe
	cfg := strings.Replace(enabled(dir), dir+"/ca.pem", inner+"/ca.pem", 1)
	if _, err := loadSync(syncFile(t, dir, cfg), gateCfg, time.Now()); err == nil {
		t.Fatal("sync subiu com a CA fora do diretório declarado")
	}
}

// readUnder lê name pela raiz de dir (os.Root): a leitura do teste fica presa ao diretório temporário dele.
func readUnder(t *testing.T, dir, name string) []byte {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	b, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The posture of a verified bundle becomes the l7 runtime layer the challenge
// reads: paranoia puts it under attack, normal takes it out (BK-O10).
func TestPostureWriterFeedsTheChallenge(t *testing.T) {
	root := t.TempDir()
	w := postureWriter(root)
	layer := &challenge.RuntimeLayer{Root: root, Clock: func() time.Time { return time.Now().Add(time.Hour) }}
	if err := w(cpsync.PostureSpec{Value: "paranoia", Owner: "soc"}); err != nil {
		t.Fatal(err)
	}
	if !layer.UnderAttack() {
		t.Fatal("paranoia not read as under attack")
	}
	if err := w(cpsync.PostureSpec{}); err != nil {
		t.Fatal(err)
	}
	layer2 := &challenge.RuntimeLayer{Root: root, Clock: time.Now}
	if layer2.UnderAttack() {
		t.Fatal("normal still read as under attack")
	}
	if postureWriter("") != nil {
		t.Fatal("writer without root")
	}
}
