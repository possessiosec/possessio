// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"bytes"
	"crypto/ed25519"
	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/internal/pqc"
	"strings"
	"testing"
	"unicode/utf8"
)

// BK-DH02, ST-400: para qualquer caminho e query, a saída cabe em 512 bytes, é idempotente, passa na gramática do
// campo path e nunca leva valor de query.
func FuzzNormalizePath(f *testing.F) {
	for _, s := range [][2]string{{"/v1/contas/12345/extrato", "inicio=2026-01-01&token=x"}, {"", ""}, {"relativo", "a"},
		{"/" + strings.Repeat("segmento/", 60), strings.Repeat("nome=1&", 40)}, {"/a//b/%2e%2e/", "a%3D=b&=x&&"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, path, query string) {
		out := NormalizePath(path, QueryNames(query))
		if len(out) > 512 || !utf8.ValidString(out) {
			t.Fatalf("saída de %d bytes ou UTF-8 inválido", len(out))
		}
		p, names := SplitNormalized(out)
		if again := NormalizePath(p, names); again != out {
			t.Fatalf("não idempotente: %q → %q", out, again)
		}
		if !normalized(out) || strings.Contains(out, "=") || strings.Count(out, "?") > 1 {
			t.Fatalf("saída fora da gramática: %q", out)
		}
	})
}

// BK-DH10: nenhuma linha de fonte derruba o processo; o que passa vira entrada válida (BK-DH01).
func FuzzSourceLinesNeverPanic(f *testing.F) {
	for _, s := range []string{`{"v":1,"seq":1,"ts":"2026-12-01T10:00:00Z","rid":"r","htm":"GET","route":"x","decision":"allow","status":200,"prev":"g","hash":"h"}`,
		`{"v":1,"rid":"r","path":"/a","params":["b"]}`, `{"request_id":"r","code":200,"source":"192.0.2.1","duration":1,"peer_cert":"` + strings.Repeat("ab", 32) + `"}`,
		`{"v":1,"rid":"r","divert":true}`, `{"v":1,"seq":2,"type":"history.request","at":"2026-12-01T10:00:00.000Z","ip":"h1.k.AAAAAAAAAAAAAAAAAAAAAA","sprev":"","prev":"p","hash":"h"}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		d := &DecisionReader{}
		dec, _, _ := d.Parse(line)
		_, _ = ParseFeed(line)
		_, _ = ParseAccess(line)
		_, _ = ParseDivert(line)
		_, _, _ = ParseEgressBlock(line)
		_, _ = EntryFromLine(line)
		_, _, _, _ = SplitLine(line)
		_ = canonicalIP(line)
		_ = dec
	})
}

// BK-DH14: a verificação de pacote nunca entra em pânico, qualquer que seja a entrada.
func FuzzVerifyPackageNeverPanics(f *testing.F) {
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	p := &Package{Format: PackageFormat, ID: "ev-20261201T100000Z-abcdefgh", Lines: []string{`{"v":1,"seq":1,"type":"history.request","dev":"x","sprev":"","prev":"p","hash":"h"}`}}
	if err := p.Sign("k", pqc.ClassicSigner(k)); err != nil {
		f.Fatal(err)
	}
	b, _ := p.Marshal()
	f.Add(b)
	f.Add([]byte(`{"format":"possessio-history-evidence/1","lines":[]}`))
	keys := map[string]ed25519.PublicKey{"k": k.Public().(ed25519.PublicKey)}
	f.Fuzz(func(t *testing.T, b []byte) {
		if q, err := ParsePackage(b); err == nil {
			_ = VerifyPackage(q, audit.ClassicKeys(keys))
		}
	})
}
