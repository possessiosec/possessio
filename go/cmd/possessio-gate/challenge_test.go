// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// BK-CH16: chave do desafio do ambiente (base64url, ≥ 32 bytes), anteriores só verificam; sem chave, uma sorteada.
func TestChallengeKeys(t *testing.T) {
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 40)
	enc := base64.RawURLEncoding.EncodeToString
	key, prev, err := challengeKeys(envOf(map[string]string{"POSSESSIO_CHALLENGE_KEY": enc(k1),
		"POSSESSIO_CHALLENGE_KEY_PREVIOUS": enc(k2) + ",," + enc(k1)}))
	if err != nil || !bytes.Equal(key, k1) || len(prev) != 2 || !bytes.Equal(prev[0], k2) || !bytes.Equal(prev[1], k1) {
		t.Fatalf("%x %x %v", key, prev, err)
	}
	a, _, err := challengeKeys(envOf(nil))
	b, _, _ := challengeKeys(envOf(nil))
	if err != nil || len(a) != 32 || bytes.Equal(a, b) {
		t.Fatalf("sem chave, uma sorteada por processo: %x %x %v", a, b, err)
	}
	for _, env := range []map[string]string{
		{"POSSESSIO_CHALLENGE_KEY": enc(k1[:31])},
		{"POSSESSIO_CHALLENGE_KEY": "não é base64"},
		{"POSSESSIO_CHALLENGE_KEY": enc(k1), "POSSESSIO_CHALLENGE_KEY_PREVIOUS": enc(k1[:8])},
	} {
		if _, _, err := challengeKeys(envOf(env)); !errors.Is(err, errPlan) {
			t.Errorf("%v aceito: %v", env, err)
		}
	}
}

func TestChallengeSecretFromFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "challenge-secret")
	if err := os.WriteFile(f, []byte("0x4AAAAAAAsegredo-de-teste\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := challengeSecret(envOf(map[string]string{"POSSESSIO_CHALLENGE_SECRET_FILE": f})); err != nil || s != "0x4AAAAAAAsegredo-de-teste" {
		t.Fatalf("%q %v", s, err)
	}
	if s, err := challengeSecret(envOf(map[string]string{"POSSESSIO_CHALLENGE_SECRET": "x"})); err != nil || s != "x" {
		t.Fatalf("env: %q %v", s, err)
	}
	if _, err := challengeSecret(envOf(map[string]string{"POSSESSIO_CHALLENGE_SECRET": "x", "POSSESSIO_CHALLENGE_SECRET_FILE": f})); err == nil {
		t.Fatal("both accepted")
	}
	if _, err := challengeSecret(envOf(map[string]string{"POSSESSIO_CHALLENGE_SECRET_FILE": f + ".none"})); err == nil {
		t.Fatal("missing file accepted")
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := challengeSecret(envOf(map[string]string{"POSSESSIO_CHALLENGE_SECRET_FILE": empty})); err != nil || s != "" {
		t.Fatalf("empty file: %q %v", s, err)
	}
}
