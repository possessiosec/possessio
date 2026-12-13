// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"testing"
)

// The files the Shirudo writes land 0600 in directories it creates, are read
// back and removed through the root of their own directory.
func TestOSFilesThroughRoot(t *testing.T) {
	dir := t.TempDir()
	n := filepath.Join(dir, "state", "shirudo", "node.json")
	var f osFiles
	if err := f.WriteFile(n, []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	if !f.Exists(n) || f.Exists(n+".tmp") {
		t.Fatal("written file missing or temporary file left")
	}
	r, name, err := inDir(n)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := r.Stat(name)
	_ = r.Close()
	if err != nil || fi.Mode().Perm() != fileMode {
		t.Fatalf("mode %v, %v", fi.Mode().Perm(), err)
	}
	if b, err := f.ReadFile(n); err != nil || string(b) != "{}\n" {
		t.Fatalf("read back %q, %v", b, err)
	}
	if err := f.Remove(n); err != nil || f.Exists(n) {
		t.Fatalf("remove: %v", err)
	}
	if err := mkdirAll(filepath.Join(dir, "out", "a", "b")); err != nil || !f.Exists(filepath.Join(dir, "out", "a", "b")) {
		t.Fatalf("mkdirAll: %v", err)
	}
}
