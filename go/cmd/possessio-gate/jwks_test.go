// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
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
