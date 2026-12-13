// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeKey(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "assertion.key")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o400); err != nil {
		t.Fatal(err)
	}
	return p
}

func verify(t *testing.T, s Signer, digest, sig []byte) {
	t.Helper()
	if len(sig) != 64 {
		t.Fatalf("assinatura com %d bytes, esperado r||s de 64", len(sig))
	}
	r, ss := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(s.Public(), digest, r, ss) {
		t.Fatal("assinatura não confere com a chave pública")
	}
}

func TestFileSignerSignsAndDerivesTheKidFromTheKey(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := Open("file:"+writeKey(t, priv), Options{Lab: true})
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256([]byte("possessio"))
	sig, err := s.SignDigest(context.Background(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	verify(t, s, d[:], sig)
	// kid = JWK Thumbprint (RFC 7638): o mesmo para a mesma chave, em qualquer implementação.
	if s.KeyID() != Thumbprint(&priv.PublicKey) || len(s.KeyID()) != 43 {
		t.Fatalf("kid %q", s.KeyID())
	}
}

func TestFileAndGeneratedKeysAreLabOnly(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// BK-H40: em produção a chave da asserção fica no HSM ou KMS; arquivo e chave gerada são recusados.
	for _, spec := range []string{"file:" + writeKey(t, priv), "generate"} {
		if _, err := Open(spec, Options{}); !errors.Is(err, ErrLabOnly) {
			t.Fatalf("%s em produção: %v", spec, err)
		}
	}
	s, err := Open("generate", Options{Lab: true})
	if err != nil || s.Public() == nil {
		t.Fatal(err)
	}
}

func TestRefusedSpecs(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	cases := map[string]error{
		"":                                       ErrSpec,
		"plaintext-key":                          ErrSpec,
		"file:":                                  ErrSpec,
		"file:/nao/existe":                       ErrKey,
		"file:" + writeKey(t, rsaKey):            ErrKey,
		"file:" + writeKey(t, p384):              ErrKey,
		"pkcs11:token=gate;object=assertion":     ErrUnsupported,
		"awskms:region=us-east-1":                ErrSpec,
		"vault-transit:addr=https://v:8200":      ErrSpec,
		"vault-transit:addr=http://v:8200;key=k": ErrSpec, // sem TLS
	}
	for spec, want := range cases {
		if _, err := Open(spec, Options{Lab: true}); !errors.Is(err, want) {
			t.Errorf("%q: %v, esperado %v", spec, err, want)
		}
	}
}

func TestSignRefusesAWrongDigestSize(t *testing.T) {
	s, _ := Open("generate", Options{Lab: true})
	if _, err := s.SignDigest(context.Background(), []byte("curto")); err == nil {
		t.Fatal("digest de tamanho errado assinado")
	}
}

func TestParseSpecKeepsValuesWithEquals(t *testing.T) {
	scheme, kv, err := parseSpec("vault-transit:addr=https://vault.example.com:8200;key=possessio-gate;token-file=/run/secrets/vault-token")
	if err != nil || scheme != "vault-transit" || kv["addr"] != "https://vault.example.com:8200" || kv["token-file"] != "/run/secrets/vault-token" {
		t.Fatalf("%s %v %v", scheme, kv, err)
	}
	if _, _, err := parseSpec("awskms:key-id=a;key-id=b"); err == nil {
		t.Fatal("chave repetida aceita")
	}
}

func TestReadSecretFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "redis-password")
	_ = os.WriteFile(p, []byte("s3cret\n"), 0o400)
	v, err := ReadSecret(p)
	if err != nil || v != "s3cret" {
		t.Fatalf("%q %v", v, err)
	}
	empty := filepath.Join(dir, "empty")
	_ = os.WriteFile(empty, []byte("\n"), 0o400)
	if _, err := ReadSecret(empty); err == nil {
		t.Fatal("segredo vazio aceito")
	}
	big := filepath.Join(dir, "big")
	_ = os.WriteFile(big, []byte(strings.Repeat("x", 70_000)), 0o400)
	if _, err := ReadSecret(big); err == nil {
		t.Fatal("segredo acima do limite aceito")
	}
	if _, err := ReadSecret(filepath.Join(dir, "nao-existe")); err == nil {
		t.Fatal("arquivo inexistente aceito")
	}
}
