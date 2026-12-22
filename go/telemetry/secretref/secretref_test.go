// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package secretref

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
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

// BK-T82; ST-1140: secret:<nome> vale fora do laboratório, só com nome fechado, e lê só do diretório de segredos.
func TestSecretRefsReadOnlyClosedNamesFromTheSecretsDir(t *testing.T) {
	for _, lab := range []bool{false, true} {
		for ref, ok := range map[string]bool{"secret:telemetry-audit-key": true, "secret:a": true, "secret:0-9": true,
			"secret:" + strings.Repeat("a", 64): true, "secret:" + strings.Repeat("a", 65): false,
			"secret:": false, "secret:-x": false, "secret:A": false, "secret:a/b": false, "secret:/etc/passwd": false,
			"secret:..": false, "secret:../x": false, "secret:a.b": false, "secret:a_b": false, "secret:a b": false, "secret:a\n": false} {
			if (Check(ref, lab) == nil) != ok {
				t.Fatalf("lab=%v Check(%q) != %v", lab, ref, ok)
			}
		}
	}
	if Check("file:/run/secrets/telemetry-audit-key", false) == nil {
		t.Fatal("file: fora do laboratório")
	}

	dir := t.TempDir()
	put := func(name string, b []byte, extra os.FileMode) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o400|extra); err != nil {
			t.Fatal(err)
		}
	}
	put("good", []byte("s3cr3t-value"), 0)
	put("group", []byte("s3cr3t-group"), 0o040)
	put("other", []byte("s3cr3t-other"), 0o004)
	put("empty", []byte("\n"), 0)
	put("big", bytes.Repeat([]byte("s"), maxSecret+1), 0)
	outside := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(outside, []byte("s3cr3t-outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := Mux{"secret": Secrets{Dir: dir}}
	if b, err := r.Resolve("secret:good"); err != nil || string(b) != "s3cr3t-value" {
		t.Fatalf("%q %v", b, err)
	}
	for _, ref := range []string{"secret:group", "secret:other", "secret:empty", "secret:big", "secret:link", "secret:subdir",
		"secret:missing", "secret:../x", "secret:" + outside, "secret:", "file:" + outside} {
		if b, err := r.Resolve(ref); err == nil {
			t.Fatalf("%s aceito: %q", ref, b)
		} else if strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("%s: erro com o valor: %v", ref, err)
		}
	}
}
