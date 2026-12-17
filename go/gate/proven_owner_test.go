// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"testing"

	"possessiosec.com/possessio/go/server"
)

// Só vira dono de uma sessão da aplicação (S-0070) quem cumpriu tudo: cada falta, sozinha, deixa o pedido "não
// provado". Hoje o decide() não repassa um pedido com essas faltas; o teste prende a defesa mesmo que isso mude.
func TestProvenOwnerNeedsEveryCheck(t *testing.T) {
	full := func() *eval {
		return &eval{claims: map[string]any{"sub": "user-1"}, proof: &server.ValidatedProof{}}
	}
	if full().provenOwner() == "" {
		t.Fatal("token, prova e nada pendente: deveria ser o dono")
	}
	viaCert := full()
	viaCert.proof, viaCert.certChecked = nil, true
	if viaCert.provenOwner() == "" {
		t.Error("certificado conferido no lugar da prova: deveria ser o dono")
	}
	for name, spoil := range map[string]func(*eval){
		"sem token":                   func(e *eval) { e.claims = nil },
		"token sem sub":               func(e *eval) { e.claims = map[string]any{} },
		"checagem que falhou":         func(e *eval) { e.failure = "proof.INVALID" },
		"dependência fora":            func(e *eval) { e.unavailable = "unavailable.REGISTRY" },
		"vínculo desconhecido":        func(e *eval) { e.boundUnknown = true },
		"sem prova e sem certificado": func(e *eval) { e.proof, e.certChecked = nil, false },
	} {
		e := full()
		spoil(e)
		if got := e.provenOwner(); got != "" {
			t.Errorf("%s: virou dono %q", name, got)
		}
	}
}
