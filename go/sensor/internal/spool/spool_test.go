// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"bytes"
	"testing"
)

// NT-11 (BK-N24)
func TestNT11FullSpoolDropsOldest(t *testing.T) {
	s, err := Open(t.TempDir(), 25)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"aaaaaaaaaa", "bbbbbbbbbb", "cccccccccc"} {
		if err := s.Put([]byte(b)); err != nil {
			t.Fatal(err)
		}
	}
	if s.Dropped() != 1 {
		t.Fatalf("dropped %d", s.Dropped())
	}
	id, b, ok := s.Oldest()
	if !ok || !bytes.Equal(b, []byte("bbbbbbbbbb")) {
		t.Fatalf("oldest %q", b)
	}
	if err := s.Ack(id); err != nil {
		t.Fatal(err)
	}
	_, b, _ = s.Oldest()
	if string(b) != "cccccccccc" {
		t.Fatalf("next %q", b)
	}
}

func TestSurvivesReopenInOrder(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, 1<<20)
	if err := s.Put([]byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put([]byte("2")); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	_, b, _ := s2.Oldest()
	if string(b) != "1" || s2.Len() != 2 {
		t.Fatalf("got %q len %d", b, s2.Len())
	}
	if err := s2.Put([]byte("3")); err != nil {
		t.Fatal(err)
	}
	id, _, _ := s2.Oldest()
	if err := s2.Ack(id); err != nil {
		t.Fatal(err)
	}
	id, _, _ = s2.Oldest()
	if err := s2.Ack(id); err != nil {
		t.Fatal(err)
	}
	_, b, _ = s2.Oldest()
	if string(b) != "3" {
		t.Fatalf("order lost: %q", b)
	}
}

func TestEnvelopeLargerThanSpoolIsRefused(t *testing.T) {
	s, _ := Open(t.TempDir(), 4)
	if err := s.Put([]byte("12345")); err == nil {
		t.Fatal("accepted an envelope larger than the whole spool")
	}
}
