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
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pki"
)

// testCA grava uma CA de aparelhos como o devices.sh grava (P-384, CA:TRUE pathlen 0, SKI) e devolve os caminhos.
func testCA(t *testing.T, dir string, keyMode os.FileMode) (certPath, keyPath string, ca *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// A CA dura mais que a folha de 24 h com folga: com a mesma duração, a folha emitida um segundo depois passava
	// do fim da CA (AFTER_ISSUER), e o teste falhava sob carga.
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "possessio device CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1, 2, 3, 4}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(der)
	k8, _ := x509.MarshalPKCS8PrivateKey(key)
	certPath, keyPath = filepath.Join(dir, "device-ca.crt"), filepath.Join(dir, "device-ca.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k8}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, keyMode); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, ca
}

func envMap(m map[string]string) func(k, d string) string {
	return func(k, d string) string {
		if v, ok := m[k]; ok {
			return v
		}
		return d
	}
}

func issueOne(t *testing.T, iss pki.DeviceCertificateIssuer, now time.Time) *x509.Certificate {
	t.Helper()
	profile := pki.DefaultDeviceProfile()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := pki.NewValidity(now.UTC().Truncate(time.Second), now.Add(24*time.Hour).UTC().Truncate(time.Second))
	out, err := pki.NewCheckedIssuer(iss, profile, func() time.Time { return now }).Issue(csr, "dev_0123456789abcdef", v)
	if err != nil {
		t.Fatal(err)
	}
	return out.Certificate
}

// BK-CD76; ST-1171: em produção sem step-ca, a CA de aparelhos vem de arquivo, sem a bandeira de laboratório, e o
// certificado emitido fecha a cadeia na CA do arquivo.
func TestFileCAIssuesCertificateChainingToTheCA(t *testing.T) {
	c, k, ca := testCA(t, t.TempDir(), 0o400)
	iss, issuing, pool, err := issuerFrom(false, envMap(map[string]string{"POSSESSIO_ENROLL_CA": "file",
		"POSSESSIO_ENROLL_DEVICE_CA_CERT_FILE": c, "POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE": k}), pki.DefaultDeviceProfile(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if !issuing().Equal(ca) {
		t.Fatal("certificado emissor não é a CA do arquivo")
	}
	now := time.Now()
	leaf := issueOne(t, iss, now)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("cadeia: %v", err)
	}
	other := x509.NewCertPool()
	_, _, ca2 := testCA(t, t.TempDir(), 0o400)
	other.AddCert(ca2)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: other, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("certificado fechou cadeia em outra CA")
	}
}

// BK-CD76; ST-1172: chave da CA legível por grupo ou outros, ausente, ou link é recusada antes de ser lida.
func TestFileCARefusesExposedOrMissingKey(t *testing.T) {
	for _, mode := range []os.FileMode{0o640, 0o604, 0o440, 0o644} {
		c, k, _ := testCA(t, t.TempDir(), mode)
		_, _, _, err := issuerFrom(false, envMap(map[string]string{"POSSESSIO_ENROLL_CA": "file",
			"POSSESSIO_ENROLL_DEVICE_CA_CERT_FILE": c, "POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE": k}), pki.DefaultDeviceProfile(), time.Now)
		if !errors.Is(err, errKeyExposed) {
			t.Fatalf("modo %04o: %v", mode, err)
		}
	}
	dir := t.TempDir()
	c, k, _ := testCA(t, dir, 0o400)
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(k, link); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "pasta.key")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]string{"link": link, "pasta": sub} {
		_, _, _, err := issuerFrom(false, envMap(map[string]string{"POSSESSIO_ENROLL_CA": "file",
			"POSSESSIO_ENROLL_DEVICE_CA_CERT_FILE": c, "POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE": key}), pki.DefaultDeviceProfile(), time.Now)
		if !errors.Is(err, errKeyExposed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, key := range map[string]string{"ausente": filepath.Join(dir, "nada.key"), "vazio": ""} {
		_, _, _, err := issuerFrom(false, envMap(map[string]string{"POSSESSIO_ENROLL_CA": "file",
			"POSSESSIO_ENROLL_DEVICE_CA_CERT_FILE": c, "POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE": key}), pki.DefaultDeviceProfile(), time.Now)
		if err == nil {
			t.Fatalf("%s: chave aceita", name)
		}
	}
	_, _, _, err := issuerFrom(false, envMap(map[string]string{"POSSESSIO_ENROLL_CA": "file", "POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE": k}),
		pki.DefaultDeviceProfile(), time.Now)
	if err == nil {
		t.Fatal("sem certificado da CA: aceito")
	}
}

// BK-CD76: chave de outra CA (restauração de outra cópia) e CA vencida são recusadas.
func TestFileCARefusesMismatchedKeyAndExpiredCA(t *testing.T) {
	c1, _, _ := testCA(t, t.TempDir(), 0o400)
	_, k2, _ := testCA(t, t.TempDir(), 0o400)
	_, _, _, err := issuerFrom(false, envMap(map[string]string{"POSSESSIO_ENROLL_CA": "file",
		"POSSESSIO_ENROLL_DEVICE_CA_CERT_FILE": c1, "POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE": k2}), pki.DefaultDeviceProfile(), time.Now)
	if err == nil {
		t.Fatal("par trocado aceito")
	}
	c, k, _ := testCA(t, t.TempDir(), 0o400)
	later := func() time.Time { return time.Now().Add(72 * time.Hour) }
	_, _, _, err = issuerFrom(false, envMap(map[string]string{"POSSESSIO_ENROLL_CA": "file",
		"POSSESSIO_ENROLL_DEVICE_CA_CERT_FILE": c, "POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE": k}), pki.DefaultDeviceProfile(), later)
	if err == nil {
		t.Fatal("CA vencida aceita")
	}
}

// BK-CD76: a CA local continua só de laboratório; modo desconhecido é recusado.
func TestLabCAStillNeedsTheLabFlag(t *testing.T) {
	lab := envMap(map[string]string{"POSSESSIO_ENROLL_CA": "lab"})
	if _, _, _, err := issuerFrom(false, lab, pki.DefaultDeviceProfile(), time.Now); err == nil {
		t.Fatal("CA de laboratório sem POSSESSIO_ENROLL_LAB=true")
	}
	iss, _, _, err := issuerFrom(true, lab, pki.DefaultDeviceProfile(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	issueOne(t, iss, time.Now())
	if _, _, _, err := issuerFrom(true, envMap(map[string]string{"POSSESSIO_ENROLL_CA": "arquivo"}), pki.DefaultDeviceProfile(), time.Now); err == nil {
		t.Fatal("modo desconhecido aceito")
	}
}

// BK-CD78; ST-1175: o listener do operador, sem autenticação própria, só em loopback.
func TestOperatorListenerOnlyOnLoopback(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:9444": true, "[::1]:9444": true, "0.0.0.0:9444": false, ":9444": false,
		"enroll:9444": false, "10.0.0.5:9444": false, "127.0.0.1": false} {
		if loopback(addr) != want {
			t.Fatalf("%s: %v", addr, !want)
		}
	}
}
