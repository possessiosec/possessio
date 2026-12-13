// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// writeAtomic troca o arquivo inteiro, com 0600, sem deixar temporário para trás, e sincroniza o diretório.
func TestWriteAtomicReplacesAndSyncsDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "estado")
	for _, body := range []string{"primeiro\n", "segundo, mais longo\n"} {
		if err := writeAtomic(dir, "f.txt", []byte(body)); err != nil {
			t.Fatal(err)
		}
		got, err := fs.ReadFile(os.DirFS(dir), "f.txt")
		if err != nil || string(got) != body {
			t.Fatalf("conteúdo %q (%v), esperado %q", got, err, body)
		}
	}
	st, err := os.Stat(filepath.Join(dir, "f.txt"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("modo %v (%v), esperado 0600", st.Mode().Perm(), err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("o diretório devia ter só o arquivo final: %v (%v)", entries, err)
	}
}

func TestSyncDirMissingIsError(t *testing.T) {
	if err := syncDir(filepath.Join(t.TempDir(), "nao-existe")); err == nil {
		t.Fatal("syncDir de diretório ausente não deu erro")
	}
}
