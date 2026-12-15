// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

// RY-T11 (ST-776; BK-RY33, BK-RY40): possessio-gate jwks imprime só a chave pública da asserção, com o kid que o gate usa.
func TestPrintJWKSIsPublicOnly(t *testing.T) {
	env := map[string]string{"POSSESSIO_GATE_ASSERTION_KEY": "generate"}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	var out bytes.Buffer
	if c := printJWKS(&out, lookup, true); c != 0 {
		t.Fatalf("saída %d", c)
	}
	s := out.String()
	if !strings.Contains(s, `"kty":"EC"`) || !strings.Contains(s, `"kid":`) || strings.Contains(s, `"d":`) {
		t.Fatalf("JWKS: %s", s)
	}
	env["POSSESSIO_GATE_ASSERTION_KEY"] = "nada:x"
	if c := printJWKS(&out, lookup, true); c != 1 {
		t.Fatalf("referência inválida: %d", c)
	}
}

// O erro de abrir a chave vai ao log numa linha só: quebra de linha e controle vindos de um erro remoto (o host e a
// resposta do KMS) não forjam outra linha de log (CodeQL go/log-injection).
func TestPrintJWKSLogsOneLine(t *testing.T) {
	if got := logSafe("kms.example: 500\nFAKE possessio-gate: ok\r\x1b[2J"); got != `kms.example: 500\nFAKE possessio-gate: ok\r?[2J` {
		t.Fatalf("logSafe: %q", got)
	}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	env := map[string]string{"POSSESSIO_GATE_ASSERTION_KEY": "nada:x\ny"}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	if c := printJWKS(&bytes.Buffer{}, lookup, true); c != 1 {
		t.Fatalf("referência inválida: %d", c)
	}
	if out := buf.String(); strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("log em mais de uma linha: %q", out)
	}
}
