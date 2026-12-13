// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package passkey

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Vetores do possessio-passkey (spec/vectors/passkey.json), gerados por tools/vectors/passkey.ts.
// encoding/json só lê o arquivo de teste; nunca entrada de segurança.
type vectors struct {
	PKCE             []struct{ Verifier, Challenge string } `json:"pkce"`
	PKCEInvalid      []string                               `json:"pkceInvalid"`
	Operation        []opVector                             `json:"operation"`
	OperationInvalid []opVector                             `json:"operationInvalid"`
}

type opVector struct {
	Reason string      `json:"reason"`
	Method string      `json:"method"`
	Path   string      `json:"path"`
	Fields [][2]string `json:"fields"`
	Input  string      `json:"input"`
	Op     string      `json:"op"`
}

func (v opVector) fields() []Field {
	out := make([]Field, 0, len(v.Fields))
	for _, f := range v.Fields {
		out = append(out, Field{Name: f[0], Value: f[1]})
	}
	return out
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "passkey.json"))
	if err != nil {
		t.Fatalf("vetores indisponíveis: %v", err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("vetores inválidos: %v", err)
	}
	return v
}
