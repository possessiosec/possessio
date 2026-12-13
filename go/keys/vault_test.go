// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeVault imita o Transit: GET /v1/<mount>/keys/<nome> e POST /v1/<mount>/sign/<nome>/sha2-256 com prehashed e
// marshaling_algorithm=jws (r||s em base64url), exigindo X-Vault-Token igual ao conteúdo atual de tokenFile.
type fakeVault struct {
	priv      *ecdsa.PrivateKey
	keyType   string
	tokenFile string
	signs     atomic.Int32
	signWith  *ecdsa.PrivateKey
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	want, _ := os.ReadFile(f.tokenFile)
	if r.Header.Get("X-Vault-Token") != strings.TrimSpace(string(want)) {
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/possessio-gate":
		der, _ := x509.MarshalPKIXPublicKey(&f.priv.PublicKey)
		pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"type": f.keyType, "latest_version": 2,
			"keys": map[string]any{"1": map[string]any{"public_key": "velha"}, "2": map[string]any{"public_key": pemKey}},
		}})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/transit/sign/possessio-gate/sha2-256":
		var body struct {
			Input      string `json:"input"`
			Prehashed  bool   `json:"prehashed"`
			Marshaling string `json:"marshaling_algorithm"`
			KeyVersion int    `json:"key_version"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.Prehashed || body.Marshaling != "jws" || body.KeyVersion != 2 {
			http.Error(w, `{"errors":["bad request"]}`, http.StatusBadRequest)
			return
		}
		digest, _ := base64.StdEncoding.DecodeString(body.Input)
		k := f.priv
		if f.signWith != nil {
			k = f.signWith
		}
		rr, ss, _ := ecdsa.Sign(rand.Reader, k, digest)
		sig := make([]byte, 64)
		rr.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
		f.signs.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"signature": "vault:v2:" + base64.RawURLEncoding.EncodeToString(sig)}})
	default:
		http.NotFound(w, r)
	}
}

func newVault(t *testing.T, keyType string) (*fakeVault, *httptest.Server, string) {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tok := filepath.Join(t.TempDir(), "vault-token")
	_ = os.WriteFile(tok, []byte("hvs.primeiro\n"), 0o400)
	f := &fakeVault{priv: priv, keyType: keyType, tokenFile: tok}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	return f, srv, tok
}

func vaultSpec(srv *httptest.Server, tok string) string {
	return "vault-transit:addr=" + srv.URL + ";key=possessio-gate;token-file=" + tok
}

func TestVaultTransitSignsWithTheKeyThatStaysInVault(t *testing.T) {
	f, srv, tok := newVault(t, "ecdsa-p256")
	s, err := Open(vaultSpec(srv, tok), Options{HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyID() != Thumbprint(&f.priv.PublicKey) {
		t.Fatal("kid não vem da chave pública do Transit")
	}
	d := sha256.Sum256([]byte("contexto"))
	sig, err := s.SignDigest(context.Background(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	verify(t, s, d[:], sig)
	// O Vault Agent renova o token no arquivo: a próxima assinatura usa o novo, sem reiniciar o gate (BK-H41).
	_ = os.WriteFile(tok, []byte("hvs.segundo"), 0o400)
	if _, err := s.SignDigest(context.Background(), d[:]); err != nil {
		t.Fatalf("token renovado: %v", err)
	}
	if f.signs.Load() != 2 {
		t.Fatalf("%d assinaturas no Transit", f.signs.Load())
	}
}

func TestVaultTransitRefusals(t *testing.T) {
	_, srv, tok := newVault(t, "rsa-2048")
	if _, err := Open(vaultSpec(srv, tok), Options{HTTPClient: srv.Client()}); err == nil {
		t.Fatal("chave do Transit que não é ecdsa-p256 aceita")
	}

	f, srv2, tok2 := newVault(t, "ecdsa-p256")
	s, err := Open(vaultSpec(srv2, tok2), Options{HTTPClient: srv2.Client()})
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256([]byte("x"))
	_ = os.WriteFile(tok2, []byte("hvs.revogado"), 0o400)
	f.tokenFile = filepath.Join(t.TempDir(), "outro")
	_ = os.WriteFile(f.tokenFile, []byte("hvs.valido"), 0o400)
	if _, err := s.SignDigest(context.Background(), d[:]); err == nil {
		t.Fatal("403 do Vault virou assinatura")
	}
	_ = os.WriteFile(tok2, []byte("hvs.valido"), 0o400)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.signWith = other
	if _, err := s.SignDigest(context.Background(), d[:]); err == nil {
		t.Fatal("assinatura de outra chave aceita (o cliente confere com a pública)")
	}
}
