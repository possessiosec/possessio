// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pemCert(t *testing.T, cn string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, server bool) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	parent, signer := tpl, k
	if ca == nil {
		tpl.IsCA, tpl.BasicConstraintsValid = true, true
	} else {
		parent, signer = ca, caKey
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		if server {
			tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, signer)
	c, _ := x509.ParseCertificate(der)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return c, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

func write(t *testing.T, dir, name string, b []byte) string {
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func freePort(t *testing.T) string {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	}()
	return l.Addr().String()
}

// Fumaça do processo inteiro: config, chaves, trilha, painel com mTLS, ingestão de um log do gate, verify-audit.
func TestRunPanelIngestAndVerifyAudit(t *testing.T) {
	dir := t.TempDir()
	ca, caKey, caPEM, _ := pemCert(t, "ca", nil, nil, false)
	_, _, srvCert, srvKey := pemCert(t, "telemetry", ca, caKey, true)
	_, _, cliCert, cliKey := pemCert(t, "operator-1", ca, caKey, false)
	var out bytes.Buffer
	if err := cli([]string{"gen-audit-key", "-out", filepath.Join(dir, "audit.key")}, &out); err != nil {
		t.Fatal(err)
	}
	pub := write(t, dir, "audit.pub", out.Bytes())
	gateLog := write(t, dir, "gate.log", nil)
	addr := freePort(t)
	cfg := `{"tenant":"tenant-a","host":"telemetry-1.example.com","lab":true,
"pseudonym_key_ref":"file:` + write(t, dir, "pseudo.key", bytes.Repeat([]byte("k"), 32)) + `",
"audit":{"dir":"` + filepath.Join(dir, "audit") + `","id":"tel","key_id":"k1","signing_key_ref":"file:` + filepath.Join(dir, "audit.key") + `"},
"store":"` + filepath.Join(dir, "siem.json") + `","spool_dir":"` + filepath.Join(dir, "spool") + `",
"panel":{"listen":"` + addr + `","cert_ref":"file:` + write(t, dir, "srv.pem", srvCert) + `","key_ref":"file:` + write(t, dir, "srv.key", srvKey) + `",
"client_ca_ref":"file:` + write(t, dir, "ca.pem", caPEM) + `"},
"inputs":{"gate_log":"` + gateLog + `"},"poll_ms":20}`
	cfgPath := write(t, dir, "telemetry.json", []byte(cfg))
	c, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, c) }()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	pair, _ := tls.X509KeyPair(cliCert, cliKey)
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}}}
	var resp *http.Response
	for i := 0; i < 100; i++ {
		resp, err = hc.Post("https://"+addr+"/v1/siem/destinations", "application/json",
			strings.NewReader(`{"id":"siem1","enabled":true,"transport":"tls","host":"127.0.0.1","port":1,"format":"json"}`))
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 201 {
		t.Fatalf("create: %d %s", resp.StatusCode, b)
	}
	noCert := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	if _, err := noCert.Get("https://" + addr + "/v1/siem/destinations"); err == nil {
		t.Fatal("painel sem certificado de cliente aceitou")
	}
	resp, err = hc.Get("https://" + addr + "/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"siem1"`) {
		t.Fatalf("health: %d %s", resp.StatusCode, b)
	}
	if err := os.WriteFile(gateLog, []byte(`{"v":1,"seq":1,"ts":"2027-01-15T08:00:00Z","decision":"deny","status":401,"reason":"proof.MISSING","prev":"g","hash":"x"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := cli([]string{"verify-audit", "-dir", filepath.Join(dir, "audit"), "-id", "tel", "-key", "k1=" + pub}, &out); err != nil {
		t.Fatalf("verify-audit: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "ok") || !strings.Contains(out.String(), "checkpoints") {
		t.Fatalf("relatório: %s", out.String())
	}
	trail, _ := filepath.Glob(filepath.Join(dir, "audit", "tel-*.log"))
	all := ""
	for _, p := range trail {
		bb, _ := os.ReadFile(filepath.Clean(p))
		all += string(bb)
	}
	for _, want := range []string{`"type":"panel.siem_destination_changed"`, `"actor":"CN=operator-1"`, `"type":"audit.chain_broken"`} {
		if !strings.Contains(all, want) {
			t.Fatalf("trilha sem %s:\n%s", want, all)
		}
	}
	// adulteração encontrada
	tamperFile(t, filepath.Join(dir, "audit"), filepath.Base(trail[0]), "operator-1", "operator-2")
	out.Reset()
	if err := cli([]string{"verify-audit", "-dir", filepath.Join(dir, "audit"), "-id", "tel", "-key", "k1=" + pub}, &out); err == nil {
		t.Fatalf("adulteração não encontrada: %s", out.String())
	}
}

func TestConfigRefusesUnknownFieldsAndInlineKeys(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []string{`{"tenant":"t","extra":1}`, `{"tenant":"t","pseudonym_key_ref":"-----BEGIN PRIVATE KEY-----"}`, `not json`} {
		if _, err := loadConfig(write(t, dir, "c.json", []byte(c))); err == nil {
			t.Fatalf("aceitou %s", c)
		}
	}
}

// jsonstrict pega a duplicata exata, mas encoding/json casa campo sem caixa: "destinations" e "Destinations" (ou
// "ſ" no lugar de "s") passariam e o último venceria. Chaves iguais por dobra de caixa são recusadas, em qualquer nível.
func TestConfigRefusesCaseFoldDuplicateKeys(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []string{
		`{"tenant":"a","Tenant":"b"}`,
		`{"tenant":"a","TENANT":"b"}`,
		`{"tenant":"a","audit":{"dir":"/x","Dir":"/y"}}`,
		`{"tenant":"a","poll_ms":1,"poll_mſ":2}`,
		`{"tenant":"a","destinations":[{"name":"x","Name":"y"}]}`,
		`{"tenant":"a","destinations":[],"Destinations":[]}`,
	} {
		if _, err := loadConfig(write(t, dir, "c.json", []byte(c))); err == nil || !strings.Contains(err.Error(), "case") {
			t.Fatalf("aceitou %s (%v)", c, err)
		}
	}
}

// tamperFile troca a primeira ocorrência de old por new no arquivo name de dir, lido e gravado por os.Root:
// a adulteração que o teste faz fica presa ao diretório temporário dele.
func tamperFile(t *testing.T, dir, name, old, new string) {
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
	if err := root.WriteFile(name, []byte(strings.Replace(string(b), old, new, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// BK-T82: fora do laboratório a telemetria lê os segredos do contêiner (secret:) e continua recusando file:.
func TestProductionProfileReadsContainerSecretsOnly(t *testing.T) {
	dir := t.TempDir()
	old := secretsDir
	secretsDir = dir
	t.Cleanup(func() { secretsDir = old })
	write(t, dir, "telemetry-pseudonym-key", bytes.Repeat([]byte("k"), 32))
	c, err := loadConfig(write(t, dir, "ok.json", []byte(`{"tenant":"t","pseudonym_key_ref":"secret:telemetry-pseudonym-key"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := resolver(c).Resolve(c.PseudonymKeyRef); err != nil || len(b) != 32 {
		t.Fatalf("%d %v", len(b), err)
	}
	if _, err := resolver(c).Resolve("file:" + filepath.Join(dir, "telemetry-pseudonym-key")); err == nil {
		t.Fatal("file: resolvido fora do laboratório")
	}
	for _, ref := range []string{"file:/run/secrets/telemetry-pseudonym-key", "secret:../telemetry", "secret:/etc/passwd"} {
		if _, err := loadConfig(write(t, dir, "bad.json", []byte(`{"tenant":"t","pseudonym_key_ref":"`+ref+`"}`))); err == nil {
			t.Fatalf("aceitou %s", ref)
		}
	}
}
