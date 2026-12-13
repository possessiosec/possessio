// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Fuzzing do caminho do gate antes da autenticação (BK-EX40..EX44): normalização do path e o certificado vindo
// da borda pelo XFCC, com a mesma CA de aparelhos das sementes de go/server.

// FuzzNormalizePath: o que sai normalizado é estável e nunca carrega o que proxy e backend leriam diferente.
func FuzzNormalizePath(f *testing.F) {
	for _, s := range []string{"/v1/transfers", "/a/./b/../c?x=1", "/a//b", "/%2e%2e/x", "/a;b", "/%7e/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		p, ok := NormalizePath(raw)
		if !ok {
			return
		}
		if p2, ok2 := NormalizePath(p); !ok2 || p2 != p {
			t.Fatalf("não idempotente: %q → %q → %q", raw, p, p2)
		}
		if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || strings.Contains(p, "/../") || strings.HasSuffix(p, "/..") {
			t.Fatalf("path ambíguo aceito: %q → %q", raw, p)
		}
	})
}

// FuzzGateXfcc: o cabeçalho inteiro pelo passo 3 do gate, com a CA de aparelhos configurada.
func FuzzGateXfcc(f *testing.F) {
	caPEM, err := os.ReadFile(filepath.Join("..", "server", "testdata", "fuzz-device-ca.pem"))
	if err != nil {
		f.Fatal(err)
	}
	pol, err := server.NewClientCertPolicy(caPEM, server.DefaultCertLimits,
		func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) })
	if err != nil {
		f.Fatal(err)
	}
	g := &Gate{}
	g.SetClientCertPolicy(pol)
	f.Add(`Hash=00;Cert="x"`)
	f.Add(`By=a;Hash=c6c611fe868b3e17d09e927a17d73fa56b146a9de5b5bb9500effd4c521714ed`)
	f.Fuzz(func(t *testing.T, h string) {
		e := certEval(h)
		g.certificate(e)
		if els, err := server.ParseXfccLimited(h); e.failure == "" && err == nil && len(els) == 1 && els[0].Cert != nil && e.x5t == nil {
			t.Fatalf("XFCC com Cert passou sem x5t: %q", h)
		}
		if e.failure != "" && e.x5t != nil {
			t.Fatalf("recusa %s com x5t preenchido", e.failure)
		}
	})
}
