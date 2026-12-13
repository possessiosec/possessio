// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestKeyFileModeAndBadLines(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	good := "# current first\nAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n"
	for _, open := range []fs.FileMode{0o644, 0o640, 0o604, 0o660, 0o700 | 0o010} {
		if keyFileClosed(open) {
			t.Fatalf("mode %o accepted for a key file", open)
		}
	}
	if !keyFileClosed(0o600) || !keyFileClosed(0o400) {
		t.Fatal("0600 and 0400 must be accepted")
	}
	if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := readKeys(p); err != nil || k.Len() != 1 {
		t.Fatalf("good key file: %v", err)
	}
	if err := os.WriteFile(p, []byte("not base64!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeys(p); err == nil {
		t.Fatal("bad line accepted")
	}
}

func TestPlanListenAndMode(t *testing.T) {
	if planListen("127.0.0.1:9194", tlsFlags{}) != nil || planListen("0.0.0.0:9194", tlsFlags{}) == nil {
		t.Fatal("clear text only on loopback")
	}
	p := filepath.Join(t.TempDir(), "m")
	_ = os.WriteFile(p, []byte(`{"mode":"enforce"}`), 0o600)
	if m, ok, err := readMode(p); err != nil || !ok || m != "enforce" {
		t.Fatalf("mode file: %v %v %v", m, ok, err)
	}
	_ = os.WriteFile(p, []byte(`{"mode":"loud"}`), 0o600)
	if _, _, err := readMode(p); err == nil {
		t.Fatal("bad mode accepted")
	}
	if _, ok, err := readMode(filepath.Join(t.TempDir(), "none")); ok || err != nil {
		t.Fatal("missing mode file keeps the config mode")
	}
}
