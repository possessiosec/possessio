// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A console da instalação padrão lê o log do WAF de um arquivo (-waf-log); o WAF só escrevia na saída padrão.
func TestLogOutputWithoutFileIsStdout(t *testing.T) {
	w, closeFn, err := logOutput("")
	if err != nil || w != os.Stdout {
		t.Fatalf("logOutput(\"\") = %v, %v; want os.Stdout", w, err)
	}
	closeFn()
}

// Sem O_CREAT: o instalador cria o arquivo (0600, 65532) e o perfil AppArmor só concede acréscimo, que não inclui
// criar. Arquivo ausente é erro, não arquivo novo com outro dono ou modo.
func TestLogOutputNeverCreates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "waf.log")
	if _, _, err := logOutput(p); err == nil {
		t.Fatal("logOutput created a missing file")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("file exists after refusal: %v", err)
	}
}

func TestLogOutputAppendsToFileAndStdout(t *testing.T) {
	p := filepath.Join(t.TempDir(), "waf.log")
	if err := os.WriteFile(p, []byte("antes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, closeFn, err := logOutput(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("depois\n")); err != nil {
		t.Fatal(err)
	}
	closeFn()
	got, _ := os.ReadFile(filepath.Clean(p))
	if string(got) != "antes\ndepois\n" {
		t.Fatalf("file = %q", got)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode changed to %v", st.Mode().Perm())
	}
}
