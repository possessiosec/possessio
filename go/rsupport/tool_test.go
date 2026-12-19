// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// privateDir é um t.TempDir que grupo e outros não gravam, qualquer que seja a umask do runner (Ubuntu usa 0002
// para quem tem grupo pessoal, e resolveTool recusa, com razão, diretório gravável pelo grupo).
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, fi.Mode().Perm()&^0o022); err != nil {
		t.Fatal(err)
	}
	return dir
}

// writeTool cria um executável de teste com o modo pedido, sem passar pela umask.
func writeTool(t *testing.T, dir, name string, mode os.FileMode) string {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile(name, []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.Chmod(name, mode); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

// O programa que a ponte roda (como root) é conferido: caminho absoluto ou nome nos diretórios fixos, arquivo
// executável de root ou do próprio processo, que grupo e outros não alteram, nem o arquivo nem o diretório.
func TestResolveToolRefusesWhatOthersCouldChange(t *testing.T) {
	dir := privateDir(t)
	good := writeTool(t, dir, "good", 0o700)
	if p, err := resolveTool(good); err != nil || p != good {
		t.Fatalf("executável do próprio usuário: %q %v", p, err)
	}
	if _, err := resolveTool(writeTool(t, dir, "groupw", 0o770)); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Errorf("gravável pelo grupo: %v", err)
	}
	if _, err := resolveTool(writeTool(t, dir, "otherw", 0o702)); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Errorf("gravável por outros: %v", err)
	}
	if _, err := resolveTool(writeTool(t, dir, "noexec", 0o600)); err == nil {
		t.Error("sem bit de execução aceito")
	}
	if _, err := resolveTool(dir); err == nil {
		t.Error("diretório aceito como programa")
	}
	for _, bad := range []string{"", "./good", "bin/sh", "../bin/sh", "good"} {
		if _, err := resolveTool(bad); err == nil {
			t.Errorf("%q aceito (relativo, ou nome fora dos diretórios fixos)", bad)
		}
	}
	// diretório que outros gravam: trocariam o arquivo
	open := t.TempDir()
	inOpen := writeTool(t, open, "tool", 0o700)
	fi, err := os.Stat(open)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, fi.Mode().Perm()|0o077); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTool(inOpen); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Errorf("diretório gravável por outros: %v", err)
	}
	// o PATH do ambiente não escolhe o programa
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := resolveTool("good"); err == nil {
		t.Error("nome achado pelo PATH do ambiente")
	}
	if p, err := resolveTool("sh"); err != nil || !strings.HasPrefix(p, "/") || filepath.Dir(p) == dir {
		t.Errorf("sh dos diretórios fixos: %q %v", p, err)
	}
	c, err := toolCommand("sh", "-c", "exit 3")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Run(); err == nil || c.ProcessState.ExitCode() != 3 || c.Args[0] != "sh" {
		t.Fatalf("toolCommand: %v %v", err, c.Args)
	}
}

// Arquivos de estado e os que o administrador passa (verify) são abertos pelo diretório: um link para fora dele
// é recusado, o nome no próprio diretório funciona.
func TestFilesAreOpenedInsideTheirDirectory(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := readIn(filepath.Join(dir, "link")); err == nil {
		t.Fatal("link para fora do diretório foi lido")
	}
	if _, err := LoadOrCreateKey(filepath.Join(dir, "link")); err == nil {
		t.Fatal("chave lida por um link para fora do diretório")
	}
	k, err := LoadOrCreateKey(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateKey(filepath.Join(dir, "key"))
	if err != nil || !k.Equal(k2) {
		t.Fatalf("a chave criada não volta igual: %v", err)
	}
	for _, f := range []string{"key", "key.pub"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, fi.Mode().Perm(), err)
		}
	}
	if pub, err := LoadPublicKey(filepath.Join(dir, "key.pub")); err != nil || !pub.Equal(k.Public()) {
		t.Fatalf("chave pública: %v", err)
	}
}

func TestExitStatusStaysInRange(t *testing.T) {
	for in, want := range map[int]uint32{0: 0, 1: 1, 255: 255, 256: 255, -1: 255, 1 << 40: 255} {
		if got := exitStatus(in); got != want {
			t.Errorf("exitStatus(%d) = %d, want %d", in, got, want)
		}
	}
}
