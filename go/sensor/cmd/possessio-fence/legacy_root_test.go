// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Caminho dos níveis legados (sem os.Root), testado em todo toolchain: só nomes simples dentro do diretório de estado, e nenhum link, nem para dentro.
func TestLegacyStateRootRefusesPathsAndLinks(t *testing.T) {
	dir := t.TempDir()
	r, err := openLegacyRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.WriteFile("ok.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "ok.json"), filepath.Join(dir, "inside.json")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", ".", "..", "../ok.json", "sub/ok.json", "inside.json"} {
		if _, err := r.ReadFile(name); err == nil {
			t.Errorf("%q lido", name)
		}
		if err := r.WriteFile(name, []byte("x"), 0o600); err == nil {
			t.Errorf("%q gravado", name)
		}
	}
	if err := r.Rename("ok.json", "../fora.json"); err == nil {
		t.Error("rename para fora aceito")
	}
	if b, err := r.ReadFile("ok.json"); err != nil || string(b) != "{}" {
		t.Fatalf("ok.json: %q %v", b, err)
	}
	if _, err := openLegacyRoot(filepath.Join(dir, "ok.json")); err == nil {
		t.Error("arquivo aceito como diretório de estado")
	}
	if _, err := legacyOpenInDir(filepath.Join(dir, "inside.json")); err == nil {
		t.Error("openInDir seguiu link")
	}
}
