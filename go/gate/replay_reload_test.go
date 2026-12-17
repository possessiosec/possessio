// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strconv"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// A prova usada antes de uma recarga continua usada depois dela (achado de revisão externa): sem cache informado,
// cada recarga montava um validador com memória vazia, e a mesma prova passava de novo.
func TestUsedProofStaysUsedAcrossReload(t *testing.T) {
	now := reloadNow
	clock := func() time.Time { return now }
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := func(age, skew int) *Config {
		c, err := ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},
"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"dpop":{"maxAgeSeconds":`+strconv.Itoa(age)+`,"skewSeconds":`+strconv.Itoa(skew)+`},
"defaultOrigin":"https://api.example.com","routes":[]}`, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	proof := &server.ValidatedProof{JKT: "chave", JTI: "prova-1"}
	for name, cache := range map[string]server.ReplayCache{"sem cache informado": nil, "cache informado": server.NewMemoryReplayCache(clock)} {
		now = reloadNow
		g := New(config(60, 0), clock, cache, &MemoryRegistry{}, server.AssertionKey{Kid: "g", Priv: k})
		record := func() bool {
			fresh, err := g.eng(&eval{cfg: g.cfg.Load()}).proofs.Record(proof)
			if err != nil {
				t.Fatal(err)
			}
			return fresh
		}
		if !record() {
			t.Fatalf("%s: a primeira vez tem de valer", name)
		}
		if err := g.Reload(config(60, 0)); err != nil {
			t.Fatal(err)
		}
		if record() {
			t.Errorf("%s: a mesma prova valeu de novo depois da recarga", name)
		}
		// A recarga que aumenta o prazo também não a solta: ela ainda seria aceita pelo prazo novo.
		if err := g.Reload(config(300, 60)); err != nil {
			t.Fatal(err)
		}
		now = reloadNow.Add(360 * time.Second)
		if record() {
			t.Errorf("%s: a prova usada com o prazo curto valeu de novo com o prazo longo", name)
		}
		now = reloadNow.Add(362 * time.Second)
		if !record() {
			t.Errorf("%s: o registro não vence nunca", name)
		}
	}
}

// O prazo da prova tem teto: é ele que diz por quanto tempo uma prova usada precisa ser lembrada.
func TestProofWindowHasACeiling(t *testing.T) {
	for in, ok := range map[string]bool{
		`"maxAgeSeconds":300,"skewSeconds":60`: true, `"maxAgeSeconds":1,"skewSeconds":0`: true, `"skewSeconds":5`: true,
		`"maxAgeSeconds":301`: false, `"maxAgeSeconds":0`: false, `"maxAgeSeconds":-1`: false,
		`"skewSeconds":61`: false, `"skewSeconds":-1`: false,
	} {
		_, err := ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},
"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},"dpop":{`+in+`},
"defaultOrigin":"https://api.example.com","routes":[]}`, reloadNow, nil)
		if (err == nil) != ok {
			t.Errorf("%s: %v", in, err)
		}
	}
}
