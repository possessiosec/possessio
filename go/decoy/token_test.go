// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"bytes"
	"testing"
	"time"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestTokenRoundTripAndBinding(t *testing.T) {
	k, err := NewKeyring(key(1))
	if err != nil {
		t.Fatal(err)
	}
	s := k.Mint(KindLink, "s:alice", 2500)
	if len(s) != TokenLen {
		t.Fatalf("token length %d", len(s))
	}
	tok, ok := k.Verify(s)
	if !ok || tok.Kind != KindLink || tok.Day != 2500 {
		t.Fatalf("verify: %+v %v", tok, ok)
	}
	if !k.SameSubject(tok, "s:alice") || k.SameSubject(tok, "s:bob") || k.SameSubject(tok, "") {
		t.Fatal("subject binding wrong")
	}
	if k.Mint(KindLink, "s:alice", 2500) == k.Mint(KindLink, "s:bob", 2500) ||
		k.Mint(KindLink, "s:alice", 2500) == k.Mint(KindLink, "s:alice", 2501) ||
		k.Mint(KindLink, "s:alice", 2500) == k.Mint(KindComment, "s:alice", 2500) {
		t.Fatal("tokens must differ per subject, day and kind (BK-Y25)")
	}
}

// A token has one spelling: the 2 spare bits of the last character must be zero. Before, whenever the last
// character was the first of its group of four, the other three spellings verified too.
func TestTokenHasOneSpelling(t *testing.T) {
	k, _ := NewKeyring(key(1))
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	for day := uint16(0); day < 200; day++ {
		s := k.Mint(KindCredential, "c:fp", day)
		accepted := 0
		for _, c := range alphabet {
			if _, ok := k.Verify(s[:TokenLen-1] + string(c)); ok {
				accepted++
			}
		}
		if accepted != 1 {
			t.Fatalf("day %d: %d spellings of the last character verify", day, accepted)
		}
	}
}

func TestTokenTamperAndForeignKeyFail(t *testing.T) {
	k, _ := NewKeyring(key(1))
	other, _ := NewKeyring(key(2))
	s := k.Mint(KindCredential, "c:fp", 2500)
	for i := range s {
		b := []byte(s)
		if b[i] == 'a' {
			b[i] = 'b'
		} else {
			b[i] = 'a'
		}
		if _, ok := k.Verify(string(b)); ok {
			t.Fatalf("tampered token at %d verified", i)
		}
	}
	if _, ok := other.Verify(s); ok {
		t.Fatal("token verified under a foreign key")
	}
	for _, bad := range []string{"", "short", s + "a", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"} {
		if _, ok := k.Verify(bad); ok {
			t.Fatalf("%q verified", bad)
		}
	}
}

func TestKeyRotationKeepsPreviousKey(t *testing.T) {
	old, _ := NewKeyring(key(1))
	s := old.Mint(KindLink, "s:alice", 2500)
	rotated, _ := NewKeyring(key(2), key(1))
	tok, ok := rotated.Verify(s)
	if !ok || tok.Key != 1 || !rotated.SameSubject(tok, "s:alice") {
		t.Fatalf("previous key must still verify: %+v %v", tok, ok)
	}
}

func TestKeyringRefusesWeakKeys(t *testing.T) {
	if _, err := NewKeyring(); err == nil {
		t.Fatal("empty ring accepted")
	}
	if _, err := NewKeyring(make([]byte, 31)); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := NewKeyring(key(1), key(2), key(3), key(4), key(5)); err == nil {
		t.Fatal("five keys accepted")
	}
}

func TestDay(t *testing.T) {
	if Day(time.Date(2020, 1, 1, 12, 0, 0, 0, time.UTC)) != 0 || Day(time.Date(2020, 1, 3, 0, 0, 0, 0, time.UTC)) != 2 {
		t.Fatal("day counter")
	}
	if Day(time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)) != 0 {
		t.Fatal("day before epoch")
	}
}
