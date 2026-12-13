// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"testing"
	"time"
)

// Espaço em volta de um valor de cabeçalho é só SP e HTAB (OWS, RFC 9110 §5.5). Outros controles (NUL, CR, LF,
// VT, ...) fazem parte do valor e o tornam malformado; antes eram aparados.
// Achado pelo FuzzDPoP numa frente que usa esta branch como base.
func TestHeaderValuesTrimOnlyOptionalWhitespace(t *testing.T) {
	jwt, tok, method, url, nonce := vectorProof(t)
	now := time.Unix(fuzzNow, 0)
	check := func(p string) error {
		v := NewValidator(ValidatorConfig{Clock: func() time.Time { return now }, Nonces: setOf{nonce: true}, RequireNonce: true})
		_, err := v.Check(DPoPRequest{DPoP: []string{p}, Method: method, HTU: url, AccessToken: &tok})
		return err
	}
	for _, p := range []string{" " + jwt, jwt + "\t", " \t" + jwt + "\t "} {
		if err := check(p); err != nil {
			t.Errorf("OWS em volta do proof recusado: %q: %v", p[:2], err)
		}
	}
	for _, c := range []string{"\x00", "\n", "\r", "\x0b", "\x0c", "\x1f"} {
		for _, p := range []string{c + jwt, jwt + c} {
			err := check(p)
			if pe, ok := err.(*ProofError); !ok || pe.Reason != ProofMalformed {
				t.Errorf("controle %q em volta do proof: %v, esperado MALFORMED", c, err)
			}
		}
	}

	if a, err := ParseAuthorization(" DPoP abc\t"); err != nil || a.Scheme != "DPoP" || a.Token != "abc" {
		t.Errorf("Authorization com OWS: %+v %v", a, err)
	}
	if a, err := ParseAuthorization("\x00DPoP abc"); err == nil && a.Scheme == "DPoP" {
		t.Error("NUL aparado antes do esquema")
	}
	if a, err := ParseAuthorization("DPoP abc\n"); err == nil && a.Token == "abc" {
		t.Error("LF aparado depois do token")
	}

	els, err := ParseXfcc("\x01Hash=ab;By=x")
	if err == nil && len(els) == 1 && els[0].Hash != nil {
		t.Error("controle aparado antes da chave do XFCC")
	}
	els, err = ParseXfcc(" Hash=ab ;\tBy=x ")
	if err != nil || len(els) != 1 || els[0].Hash == nil || *els[0].Hash != "ab" {
		t.Errorf("XFCC com OWS: %v %v", els, err)
	}
}
