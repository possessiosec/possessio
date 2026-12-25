// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/jsonstrict"
)

// BK-CO39: sync-trust grava só a org e as chaves públicas do piso, 0644, e recusa o que não é público.
func TestSyncTrustWritesOnlyPublic(t *testing.T) {
	dir := t.TempDir()
	certFiles(t, dir, []string{"acme"})
	cfg := syncFile(t, dir, enabled(dir))
	out := filepath.Join(dir, "trust.json")
	var stderr bytes.Buffer
	if code := syncTrust([]string{"-config", cfg, "-out", out}, &stderr); code != 0 {
		t.Fatalf("%d %s", code, stderr.String())
	}
	b, err := os.ReadFile(filepath.Clean(out))
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(out)
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("modo %v %v", st.Mode(), err)
	}
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil || m["org"] != "acme" || len(m) != 2 {
		t.Fatalf("%s %v", b, err)
	}
	for _, bad := range []string{dir, "cp.example.com", "gate.key", "BEGIN"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("o arquivo leva %q: %s", bad, b)
		}
	}
	if _, err := cpsync.TrustFromJSON(string(b)); err != nil {
		t.Fatal(err)
	}
	// a mesma configuração dá os mesmos bytes
	if code := syncTrust([]string{"-config", cfg, "-out", out}, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	if again, _ := os.ReadFile(filepath.Clean(out)); !bytes.Equal(again, b) {
		t.Error("saída não determinística")
	}
	withD := strings.Replace(enabled(dir), `"y":`, `"d":"AAAA","y":`, 1)
	for name, args := range map[string][]string{
		"chave com d":     {"-config", syncFile(t, dir, withD), "-out", filepath.Join(dir, "d.json")},
		"sync desligado":  {"-config", syncFile(t, dir, `{"enabled":false}`), "-out", filepath.Join(dir, "off.json")},
		"sem -out":        {"-config", cfg},
		"argumento solto": {"-config", cfg, "-out", out, "x"},
	} {
		if code := syncTrust(args, &stderr); code == 0 {
			t.Errorf("%s: aceito", name)
		}
	}
	for _, f := range []string{"d.json", "off.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s gravado numa recusa", f)
		}
	}
	certFiles(t, dir, []string{"a", "b"})
	if _, err := buildSyncTrust(syncFile(t, dir, enabled(dir))); err == nil {
		t.Error("certificado com duas organizações aceito")
	}
}
