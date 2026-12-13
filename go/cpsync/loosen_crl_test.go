// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"strings"
	"testing"
)

// Tirar um certificado da lista de revogados é afrouxamento (BK-R14): devolve acesso a quem tinha perdido.
func TestRemovingARevokedCertificateIsLoosening(t *testing.T) {
	st := &State{Trust: Trust{HasCRL: true, Revoked: []string{"a", "b"}}}
	has := func(b *Bundle) bool {
		return strings.Contains(strings.Join(Loosenings(st, b), ";"), "crl: entry removed")
	}
	if !has(&Bundle{Trust: Trust{HasCRL: true, Revoked: []string{"a"}}}) {
		t.Fatal("tirar um revogado não contou como afrouxamento")
	}
	if !has(&Bundle{Trust: Trust{HasCRL: true, Revoked: []string{"a", "c"}}}) {
		t.Fatal("trocar um revogado por outro não contou como afrouxamento")
	}
	if has(&Bundle{Trust: Trust{HasCRL: true, Revoked: []string{"b", "a", "c"}}}) {
		t.Fatal("acrescentar revogado contou como afrouxamento")
	}
}
