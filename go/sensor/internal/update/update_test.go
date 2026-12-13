// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func signed(t *testing.T, priv ed25519.PrivateKey, m Manifest) []byte {
	w, err := Sign(m, priv)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// NT-15 (BK-N71)
func TestNT15ManifestRefusals(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	bin := []byte("new binary")
	ok := Manifest{Version: "1.3.0", Tier: "modern", OS: "linux", Arch: "amd64", SHA256: sum(bin)}
	self := Running{Version: "1.2.9", Tier: "modern", OS: "linux", Arch: "amd64"}

	if _, err := Verify(signed(t, priv, ok), pub, self); err != nil {
		t.Fatalf("good manifest: %v", err)
	}
	bad := map[string][]byte{
		"bad_signature": signed(t, other, ok),
		"tier_mismatch": signed(t, priv, with(ok, func(m *Manifest) { m.Tier = "legacy-linux" })),
		"os_mismatch":   signed(t, priv, with(ok, func(m *Manifest) { m.OS = "windows" })),
		"arch_mismatch": signed(t, priv, with(ok, func(m *Manifest) { m.Arch = "arm64" })),
		"not_newer":     signed(t, priv, with(ok, func(m *Manifest) { m.Version = "1.2.9" })),
		"not_newer ":    signed(t, priv, with(ok, func(m *Manifest) { m.Version = "1.2.10" })),
		"bad_version":   signed(t, priv, with(ok, func(m *Manifest) { m.Version = "1.3" })),
	}
	self2 := self
	self2.Version = "1.2.10"
	for want, w := range bad {
		run := self
		if want == "not_newer " {
			run = self2
		}
		if _, err := Verify(w, pub, run); err == nil || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
			t.Errorf("%s: got %v", want, err)
		}
	}

	dir := t.TempDir()
	m, _ := Verify(signed(t, priv, ok), pub, self)
	if _, err := Stage(dir, m, []byte("tampered")); err == nil || !strings.Contains(err.Error(), "hash_mismatch") {
		t.Fatalf("hash: %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("a refused binary was left staged")
	}
	p, err := Stage(dir, m, bin)
	if err != nil || filepath.Dir(p) != dir {
		t.Fatalf("stage: %s %v", p, err)
	}
	if b, _ := os.ReadFile(filepath.Clean(p)); string(b) != string(bin) {
		t.Fatal("staged content differs")
	}
}

func TestVersionOrderIsNumeric(t *testing.T) {
	if !newer("1.10.0", "1.9.9") || newer("1.9.9", "1.10.0") || newer("2.0.0", "2.0.0") {
		t.Fatal("numeric order")
	}
}

func with(m Manifest, f func(*Manifest)) Manifest { f(&m); return m }
