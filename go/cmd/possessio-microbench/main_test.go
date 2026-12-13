// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// O fixture é lido pelo diretório que o contém, relativo ou absoluto; um link simbólico para fora dele é recusado.
func TestReadFixtureStaysInItsDirectory(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "fixture.json")
	if err := os.WriteFile(p, []byte(`{"now":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readFixture(p); err != nil || string(got) != `{"now":1}` {
		t.Fatalf("absoluto: %q %v", got, err)
	}
	t.Chdir(dir)
	if got, err := readFixture("fixture.json"); err != nil || string(got) != `{"now":1}` {
		t.Fatalf("relativo: %q %v", got, err)
	}
	outside := filepath.Join(t.TempDir(), "other.json")
	if err := os.WriteFile(outside, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := readFixture(filepath.Join(dir, "link.json")); err == nil {
		t.Fatal("link simbólico para fora do diretório foi seguido")
	}
	if _, err := readFixture(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("arquivo ausente lido")
	}
}
