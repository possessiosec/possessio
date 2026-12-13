// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package passkey

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestPKCEIgualAosVetores(t *testing.T) {
	for _, v := range loadVectors(t).PKCE {
		if !IsValidVerifier(v.Verifier) {
			t.Fatalf("verifier recusado: %s", v.Verifier)
		}
		got, err := ChallengeS256(v.Verifier)
		if err != nil || got != v.Challenge {
			t.Fatalf("challenge %q, quer %q (%v)", got, v.Challenge, err)
		}
		if !VerifyPKCE(v.Verifier, v.Challenge) {
			t.Fatal("verify falhou")
		}
	}
}

func TestPKCERecusaVerifierForaDoFormato(t *testing.T) {
	for _, bad := range loadVectors(t).PKCEInvalid {
		if IsValidVerifier(bad) {
			t.Fatalf("aceitou %q", bad)
		}
		if _, err := ChallengeS256(bad); err == nil {
			t.Fatalf("challenge de %q", bad)
		}
		if VerifyPKCE(bad, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM") {
			t.Fatalf("verify de %q", bad)
		}
	}
}

func TestPKCEComOutroVerifierNaoConfere(t *testing.T) {
	v := loadVectors(t).PKCE
	if VerifyPKCE(v[1].Verifier, v[0].Challenge) || VerifyPKCE(v[0].Verifier, "") {
		t.Fatal("conferiu o que não devia")
	}
}

func TestHashDaOperacaoIgualAosVetores(t *testing.T) {
	for _, v := range loadVectors(t).Operation {
		in, err := OperationCanonicalInput(v.Method, v.Path, v.fields())
		if err != nil {
			t.Fatal(err)
		}
		if got := base64.RawURLEncoding.EncodeToString(in); got != v.Input {
			t.Fatalf("entrada %s, quer %s", got, v.Input)
		}
		if got, _ := OperationHash(v.Method, v.Path, v.fields()); got != v.Op {
			t.Fatalf("op %s, quer %s", got, v.Op)
		}
	}
}

func TestHashDaOperacaoMudaComOValorENaoComAOrdem(t *testing.T) {
	ops := loadVectors(t).Operation
	if ops[0].Op != ops[1].Op || ops[1].Op == ops[2].Op || ops[5].Op == ops[6].Op {
		t.Fatal("ordem ou fronteira mudou o hash")
	}
}

func TestHashDaOperacaoRecusaEntradaAmbigua(t *testing.T) {
	for _, v := range loadVectors(t).OperationInvalid {
		if _, err := OperationHash(v.Method, v.Path, v.fields()); err == nil {
			t.Fatalf("aceitou %s", v.Reason)
		}
	}
}

func TestHashDaOperacaoRecusaUTF8Invalido(t *testing.T) {
	if _, err := OperationHash("POST", "/x", []Field{{Name: "a", Value: string([]byte{0xff})}}); err == nil {
		t.Fatal("aceitou UTF-8 inválido")
	}
	if _, err := OperationHash("POST", "/"+strings.Repeat("\xc3", 1), nil); err == nil {
		t.Fatal("aceitou caminho com UTF-8 inválido")
	}
}
