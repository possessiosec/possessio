// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"os"
	"path/filepath"
	"testing"
)

// A trilha e os eventos são acrescentados pelo diretório de estado: linha a linha no arquivo dele, e um link no
// lugar do arquivo apontando para fora não leva a escrita para lá.
func TestAppendLineStaysInStateDir(t *testing.T) {
	state, outside := t.TempDir(), t.TempDir()
	p := filepath.Join(state, "events.jsonl")
	for _, l := range []string{`{"n":1}`, `{"n":2}`} {
		if err := appendLine(p, []byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if b, err := root.ReadFile("events.jsonl"); err != nil || string(b) != "{\"n\":1}\n{\"n\":2}\n" {
		t.Fatalf("linhas: %q %v", b, err)
	}
	target := filepath.Join(outside, "victim")
	if err := os.Symlink(target, filepath.Join(state, "trail.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := appendLine(filepath.Join(state, "trail.jsonl"), []byte(`{"n":3}`)); err == nil {
		t.Fatal("o link para fora do diretório de estado foi seguido")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("arquivo criado fora do diretório de estado: %v", err)
	}
}
