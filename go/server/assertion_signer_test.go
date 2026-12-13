// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// remoteSigner faz o papel do KMS: a privada fica aqui, o ContextSigner só vê a interface (BK-H40).
type remoteSigner struct {
	priv  *ecdsa.PrivateKey
	calls int
	fail  bool
}

func (r *remoteSigner) Public() *ecdsa.PublicKey { return &r.priv.PublicKey }

func (r *remoteSigner) SignDigest(_ context.Context, d []byte) ([]byte, error) {
	r.calls++
	if r.fail {
		return nil, errors.New("kms fora do ar")
	}
	rr, ss, err := ecdsa.Sign(rand.Reader, r.priv, d)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	rr.FillBytes(out[:32])
	ss.FillBytes(out[32:])
	return out, nil
}

func TestContextSignerUsesAnExternalSigner(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rs := &remoteSigner{priv: priv}
	s := &ContextSigner{Key: AssertionKey{Kid: "kms-1", Signer: rs}, Issuer: "https://gate.example.com", Lifetime: 30 * time.Second,
		Clock: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	jws, err := s.Sign(ContextClaims{Aud: "https://api.example.com", Mode: "enforce", HTM: "GET", HTU: "https://api.example.com/x", RID: "r1"})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(jws, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rs.calls != 1 || !ecdsa.Verify(&priv.PublicKey, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("asserção não assinada pelo signer externo")
	}
	if !strings.Contains(s.Key.PublicJWKS(), `"kid":"kms-1"`) {
		t.Fatal("JWKS sem o kid do signer")
	}
	x := make([]byte, 32)
	priv.X.FillBytes(x)
	if !strings.Contains(s.Key.PublicJWKS(), base64.RawURLEncoding.EncodeToString(x)) {
		t.Fatal("JWKS não publica a chave pública do signer")
	}
	rs.fail = true
	if _, err := s.Sign(ContextClaims{Mode: "enforce"}); err == nil {
		t.Fatal("falha do KMS virou asserção")
	}
}
