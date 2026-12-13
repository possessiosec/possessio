// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func call(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var o, e bytes.Buffer
	stdout, stderr, outErr = &o, &e, nil
	now = func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) }
	code := run(args)
	return code, o.String(), e.String()
}

// BK-KM07, BK-KM21, BK-KM23 (ST-482).
func TestSoftwareKeyLifecycleFromGenerateToRetire(t *testing.T) {
	dir := t.TempDir()
	pass := filepath.Join(dir, "pass")
	_ = os.WriteFile(pass, []byte("senha longa de teste para o kms virtual"), 0o400)
	risk, logp := filepath.Join(dir, "software-risk.json"), filepath.Join(dir, "keys.jsonl")
	kd := filepath.Join(dir, "keys")
	if err := os.Mkdir(kd, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(kd, "sync.softkms")

	if c, _, _ := call(t, "generate", "--purpose", "sync", "--out", key, "--passphrase-file", pass); c != 0 {
		t.Fatal("generate")
	}
	spec := "softkms:file=" + key + ";passphrase-file=" + pass + ";risk=" + risk
	// Sem aceite, a chave não abre fora do laboratório.
	if c, _, e := call(t, "public", "--key", spec); c != 2 || !strings.Contains(e, "aceite") {
		t.Fatalf("sem aceite: %d %s", c, e)
	}
	// Sem --i-accept, mostra o risco e não grava.
	if c, _, e := call(t, "accept-risk", "--by", "operador", "--purposes", "sync", "--out", risk, "--log", logp); c != 2 || !strings.Contains(e, "NÃO recomendado") {
		t.Fatalf("aceite sem confirmação: %d", c)
	}
	if _, err := os.Stat(risk); err == nil {
		t.Fatal("gravou sem --i-accept")
	}
	if c, _, e := call(t, "accept-risk", "--by", "operador", "--purposes", "sync", "--out", risk, "--log", logp, "--i-accept"); c != 0 {
		t.Fatal(e)
	}
	if c, o, e := call(t, "public", "--key", spec); c != 0 || !strings.Contains(o, `"kty":"EC"`) {
		t.Fatalf("com aceite: %d %s", c, e)
	}
	c, o, _ := call(t, "status", "--risk", risk, "--dir", kd)
	var st Status
	if c != 0 || json.Unmarshal([]byte(o), &st) != nil || !st.Software || !st.Valid || len(st.Keys) != 1 || st.Acceptance.AcceptedBy != "operador" {
		t.Fatalf("status: %s", o)
	}
	// Conferência: destino igual à origem é importação e é recusado (saída 3).
	if c, o, _ := call(t, "migrate", "check", "--purpose", "sync", "--from", spec, "--to", spec, "--log", logp); c != 3 || !strings.Contains(o, "importada") {
		t.Fatalf("check com a mesma chave: %d %s", c, o)
	}
	csr := filepath.Join(dir, "x.csr")
	if c, _, e := call(t, "csr", "--key", spec, "--subject", "CN=Possessio Device Intermediate 2027,O=Lab", "--out", csr); c != 0 {
		t.Fatal(e)
	}
	raw := readIn(t, csr)
	b, _ := pem.Decode(raw)
	req, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || req.CheckSignature() != nil || req.Subject.CommonName != "Possessio Device Intermediate 2027" {
		t.Fatalf("CSR: %v", err)
	}
	if c, o, _ := call(t, "plan", "--provider", "gcp", "--tier", "hsm", "--purpose", "sync", "--param", "project=possessio-lab"); c != 0 ||
		!strings.Contains(o, "--protection-level hsm") || !strings.Contains(o, "projects/possessio-lab/") {
		t.Fatalf("plano: %s", o)
	}
	if c, _, e := call(t, "retire", "--purpose", "sync", "--risk", risk, "--file", key, "--log", logp); c != 0 {
		t.Fatal(e)
	}
	if _, err := os.Stat(key); err == nil {
		t.Fatal("arquivo da chave ficou")
	}
	if _, err := os.Stat(risk); err == nil {
		t.Fatal("aceite sem usos ficou")
	}
	logRaw := readIn(t, logp)
	for _, ev := range []string{"software_risk_accepted", "migration_checked", "software_key_retired"} {
		if !strings.Contains(string(logRaw), ev) {
			t.Fatalf("registro sem %s", ev)
		}
	}
}

func readIn(t *testing.T, path string) []byte {
	t.Helper()
	r, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	b, err := r.ReadFile(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
