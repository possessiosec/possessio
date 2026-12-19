// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"strconv"
	"testing"
	"time"
)

// Condições do validador e do vínculo que o estudo de mutação achou sem teste.

// A janela do iat: sem configuração, 300 s no passado e 60 s no futuro; configurada, vale o que veio, nos dois lados.
func TestValidatorIatWindowDefaultsAndOverrides(t *testing.T) {
	k := fuzzKey(t)
	pub, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	const now = 1700000000
	n := 0
	proof := func(iat int64) string {
		n++
		return es256(k, `{"alg":"ES256","typ":"dpop+jwt","jwk":{"kty":"EC","crv":"P-256","x":"`+b64(pub[1:33])+`","y":"`+b64(pub[33:])+`"}}`,
			`{"htm":"GET","htu":"https://a.example/x","iat":`+strconv.FormatInt(iat, 10)+`,"jti":"jti-janela-`+strconv.Itoa(n)+`-0123456789"}`)
	}
	clock := func() time.Time { return time.Unix(now, 0) }
	for _, c := range []struct {
		name         string
		maxAge, skew time.Duration
		iat          int64
		ok           bool
	}{
		{"padrão, 200 s atrás", 0, 0, now - 200, true},
		{"padrão, 30 s à frente", 0, 0, now + 30, true},
		{"padrão, 400 s atrás", 0, 0, now - 400, false},
		{"padrão, 90 s à frente", 0, 0, now + 90, false},
		{"idade 10 s, 30 s atrás", 10 * time.Second, 0, now - 30, false},
		{"idade 10 s, 5 s atrás", 10 * time.Second, 0, now - 5, true},
		{"folga 5 s, 30 s à frente", 0, 5 * time.Second, now + 30, false},
		{"folga 5 s, 3 s à frente", 0, 5 * time.Second, now + 3, true},
	} {
		v := NewValidator(ValidatorConfig{Clock: clock, MaxAge: c.maxAge, ClockSkew: c.skew})
		if _, err := v.Check(DPoPRequest{DPoP: []string{proof(c.iat)}, Method: "GET", HTU: "https://a.example/x"}); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// Com mais de 100 mil entradas, o cache de replay apaga as vencidas antes de gravar: a memória não cresce sem fim.
func TestMemoryReplayCacheSweepsWhenLarge(t *testing.T) {
	now := time.Unix(1700000000, 0)
	m := NewMemoryReplayCache(func() time.Time { return now })
	for i := range 100_001 {
		m.seen["k "+strconv.Itoa(i)] = now.UnixMilli() - 1
	}
	if first, err := m.FirstSeen("k", "novo", time.Minute); !first || err != nil {
		t.Fatalf("jti novo: %v %v", first, err)
	}
	if len(m.seen) != 1 {
		t.Errorf("depois de gravar com 100.001 entradas vencidas: %d entradas, quero 1", len(m.seen))
	}
}

// Um cnf com jkt ou x5t#S256 que não é texto nunca casa, nem com um valor apresentado vazio.
func TestBindingNonStringCnfNeverMatches(t *testing.T) {
	empty, dpop := "", "DPoP"
	for _, v := range []any{0, false, map[string]any{}, []any{}} {
		if r, err := CheckTokenBinding(map[string]any{"x5t#S256": v}, nil, nil, &empty); err == nil {
			t.Errorf("x5t#S256 %#v contra certificado vazio: %v", v, r)
		}
		if r, err := CheckTokenBinding(map[string]any{"jkt": v}, &dpop, &empty, nil); err == nil {
			t.Errorf("jkt %#v contra prova vazia: %v", v, r)
		}
	}
}
