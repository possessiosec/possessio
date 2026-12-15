// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// POSSESSIO_BSIG_CONFIG com sessionHeaders monta a assinatura; nome inválido ou tipo errado recusa a subida.
func TestBrowserSigSessionHeaders(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "bsig.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	run := func(path string) error {
		lookup := func(k string) (string, bool) {
			if k == "POSSESSIO_BSIG_CONFIG" {
				return path, true
			}
			return "", false
		}
		_, err := browserSig(lookup, false, time.Now, server.NewMemoryReplayCache(nil))
		return err
	}
	if err := run(write(`{"sessionCookies":["token"],"sessionHeaders":["authorization"]}`)); err != nil {
		t.Fatalf("configuração válida recusada: %v", err)
	}
	for _, bad := range []string{
		`{"sessionHeaders":["Authorization"]}`,
		`{"sessionHeaders":["cookie"]}`,
		`{"sessionHeaders":"authorization"}`,
		`{"sessionHeaders":[1]}`,
	} {
		if err := run(write(bad)); err == nil {
			t.Fatalf("aceito: %s", bad)
		}
	}
}
