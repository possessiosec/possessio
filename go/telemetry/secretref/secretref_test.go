// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package secretref

import (
	"os"
	"path/filepath"
	"testing"
)

// BK-T62
func TestCheckAcceptsReferencesOnly(t *testing.T) {
	for _, ok := range []string{"vault:secret/data/siem#client_key", "kms:projects/p/keys/k", "file:/run/secrets/ca.pem"} {
		if err := Check(ok, true); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
	if err := Check("file:/run/secrets/ca.pem", false); err == nil {
		t.Fatal("file: fora do laboratório")
	}
	for _, bad := range []string{"", "-----BEGIN PRIVATE KEY-----\nMIIB", "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA", "http://x/y",
		"vault:", "vault:../../etc", "file:relative/path", "s3cr3t-password"} {
		if err := Check(bad, true); err == nil {
			t.Fatalf("aceitou %q", bad)
		}
	}
	if !LooksInline("x -----BEGIN CERTIFICATE----- y") || !LooksInline(`{"kty":"EC","d":"abc"}`) || LooksInline("vault:a#b") {
		t.Fatal("LooksInline")
	}
}

func TestFileResolverReadsOnlyFileRefs(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k.pem")
	if err := os.WriteFile(p, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := Mux{"file": Files{}}
	b, err := r.Resolve("file:" + p)
	if err != nil || string(b) != "data" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := r.Resolve("vault:a#b"); err == nil {
		t.Fatal("sem resolvedor de vault deveria falhar")
	}
}
