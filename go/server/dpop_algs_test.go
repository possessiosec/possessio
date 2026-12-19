// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// S-0064: proofs ES384 (P-384) aceitos por padrão, ES256 segue aceito na transição, a curva é a que o alg fixa e
// ML-DSA-65 só entra com a lista do operador (ST-900..ST-905, BK-CA01..CA05).

const algsHTU = "https://api.example.com/v1/accounts"

var algsNow = time.Unix(1_800_000_000, 0)

func ecJWK(pub *ecdsa.PublicKey) map[string]any {
	size := (pub.Curve.Params().BitSize + 7) / 8
	raw, err := pub.Bytes()
	if err != nil {
		panic(err)
	}
	return map[string]any{"kty": "EC", "crv": pub.Curve.Params().Name, "x": b64(raw[1 : 1+size]), "y": b64(raw[1+size:])}
}

// signedProof monta um proof com o cabeçalho e assina a entrada com sign.
func signedProof(t *testing.T, header map[string]any, sign func(input []byte) []byte) string {
	t.Helper()
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(map[string]any{"jti": "jti-" + b64(randBytes(12)), "htm": "GET", "htu": algsHTU, "iat": algsNow.Unix()})
	input := b64(h) + "." + b64(p)
	return input + "." + b64(sign([]byte(input)))
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func ecSign(key *ecdsa.PrivateKey, hash string) func([]byte) []byte {
	return func(in []byte) []byte {
		var d []byte
		if hash == "SHA-384" {
			h := sha512.Sum384(in)
			d = h[:]
		} else {
			h := sha256.Sum256(in)
			d = h[:]
		}
		r, s, err := ecdsa.Sign(rand.Reader, key, d)
		if err != nil {
			panic(err)
		}
		size := (key.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out
	}
}

func checkAlgs(algs []string, proof string) (*ValidatedProof, error) {
	v := NewValidator(ValidatorConfig{Clock: func() time.Time { return algsNow }, Algs: algs})
	return v.Check(DPoPRequest{DPoP: []string{proof}, Method: "GET", HTU: algsHTU})
}

func proofReasonOf(err error) ProofReason {
	if pe, ok := err.(*ProofError); ok {
		return pe.Reason
	}
	return ""
}

func TestProofES384AcceptedByDefault(t *testing.T) {
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	jwk := ecJWK(&k384.PublicKey)
	proof := signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": "ES384", "jwk": jwk}, ecSign(k384, "SHA-384"))
	p, err := checkAlgs(nil, proof)
	if err != nil {
		t.Fatalf("ES384 recusado: %v", err)
	}
	want, _ := Thumbprint(jwk)
	if p.JKT != want || p.Alg != AlgES384 {
		t.Fatalf("jkt %s alg %s, esperado %s ES384", p.JKT, p.Alg, want)
	}
}

func TestProofES256StillAcceptedByDefault(t *testing.T) {
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	proof := signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": ecJWK(&k256.PublicKey)}, ecSign(k256, "SHA-256"))
	if p, err := checkAlgs(nil, proof); err != nil || p.Alg != AlgES256 {
		t.Fatalf("ES256 na transição: %v %+v", err, p)
	}
}

// ST-900: a curva vem do alg. Chave P-256 com alg ES384 (ou P-384 com ES256) é JWK, nunca aceita.
func TestProofCurveFixedByAlg(t *testing.T) {
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	cases := []struct {
		name string
		alg  string
		key  *ecdsa.PrivateKey
		hash string
	}{
		{"P-256 com ES384", "ES384", k256, "SHA-384"},
		{"P-256 com ES384 e SHA-256", "ES384", k256, "SHA-256"},
		{"P-384 com ES256", "ES256", k384, "SHA-256"},
		{"P-384 com ES256 e SHA-384", "ES256", k384, "SHA-384"},
	}
	for _, c := range cases {
		proof := signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": c.alg, "jwk": ecJWK(&c.key.PublicKey)}, ecSign(c.key, c.hash))
		if _, err := checkAlgs(nil, proof); proofReasonOf(err) != ProofJWK {
			t.Errorf("%s: %v, esperado JWK", c.name, err)
		}
	}
	// assinatura do tamanho da outra curva, mesmo com chave e alg coerentes
	proof := signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": "ES384", "jwk": ecJWK(&k384.PublicKey)}, func(in []byte) []byte {
		return ecSign(k384, "SHA-384")(in)[:64]
	})
	if _, err := checkAlgs(nil, proof); proofReasonOf(err) != ProofSignature {
		t.Errorf("ES384 com 64 bytes: %v, esperado SIGNATURE", err)
	}
	// SHA-256 com chave P-384 e alg ES384: a assinatura não confere
	proof = signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": "ES384", "jwk": ecJWK(&k384.PublicKey)}, ecSign(k384, "SHA-256"))
	if _, err := checkAlgs(nil, proof); proofReasonOf(err) != ProofSignature {
		t.Errorf("ES384 assinado com SHA-256: %v, esperado SIGNATURE", err)
	}
}

// ST-901: o operador fecha o ES256 quando a frota permitir; o desafio anuncia só o que é aceito.
func TestProofAlgsOperatorList(t *testing.T) {
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	proof := signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": ecJWK(&k256.PublicKey)}, ecSign(k256, "SHA-256"))
	_, err := checkAlgs([]string{AlgES384}, proof)
	if proofReasonOf(err) != ProofAlg {
		t.Fatalf("ES256 com lista só ES384: %v, esperado ALG", err)
	}
	if got := err.(*ProofError).WWWAuthenticate(); got != `DPoP error="invalid_dpop_proof", algs="ES384"` {
		t.Fatalf("desafio: %s", got)
	}
	if got := (&ProofError{Reason: ProofNonce}).WWWAuthenticate(); got != `DPoP error="use_dpop_nonce", algs="ES384 ES256"` {
		t.Fatalf("desafio padrão: %s", got)
	}
	for _, bad := range [][]string{{}, {"ES512"}, {"ES256", "ES256"}, {"none"}, {"es384"}, {"HS256"}} {
		if CheckProofAlgs(bad) == nil && len(bad) > 0 {
			t.Errorf("lista %v aceita", bad)
		}
	}
	for _, alg := range []string{"none", "HS256", "ES512", "RS256", "PS256", "EdDSA", "es384", "ES384 "} {
		k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		proof := signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": alg, "jwk": ecJWK(&k384.PublicKey)}, ecSign(k384, "SHA-384"))
		if _, err := checkAlgs(nil, proof); proofReasonOf(err) != ProofAlg {
			t.Errorf("alg %q: %v, esperado ALG", alg, err)
		}
	}
}

// ST-902: coordenada P-384 não canônica (padding, bits finais, tamanho de P-256) é JWK.
func TestP384JWKCanonical(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	jwk := ecJWK(&k.PublicKey)
	if _, err := P384PublicKey(jwk); err != nil {
		t.Fatal(err)
	}
	x := jwk["x"].(string)
	for name, mut := range map[string]map[string]any{
		"padding":  {"x": x + "="},
		"curto":    {"x": x[:43]},
		"privado":  {"d": x},
		"crv P256": {"crv": "P-256"},
		"y=x":      {"y": x},
	} {
		m := map[string]any{}
		for k, v := range jwk {
			m[k] = v
		}
		for k, v := range mut {
			m[k] = v
		}
		if _, err := P384PublicKey(m); err == nil {
			t.Errorf("%s: aceito", name)
		}
	}
	if _, err := ECPublicKeyFor("ES512", jwk); err == nil {
		t.Error("ES512 importou chave")
	}
}

// ST-903: ML-DSA-65 desligado por padrão; com a lista do operador, aceito e com jkt da chave AKP.
func TestProofMLDSA65BehindConfig(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]any{"kty": "AKP", "alg": AlgMLDSA65, "pub": b64(sk.PublicKey().Bytes())}
	sign := func(in []byte) []byte {
		sig, err := sk.Sign(nil, in, &mldsa.Options{})
		if err != nil {
			panic(err)
		}
		return sig
	}
	proof := signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": AlgMLDSA65, "jwk": jwk}, sign)
	if len(proof) <= MaxProofLength {
		t.Logf("proof ML-DSA-65 com %d bytes", len(proof))
	}
	if _, err := checkAlgs(nil, proof); proofReasonOf(err) != ProofMalformed && proofReasonOf(err) != ProofAlg {
		t.Fatalf("ML-DSA-65 sem configuração: %v, esperado recusa", err)
	}
	p, err := checkAlgs([]string{AlgES384, AlgES256, AlgMLDSA65}, proof)
	if err != nil {
		t.Fatalf("ML-DSA-65 configurado recusado: %v", err)
	}
	want, _ := Thumbprint(jwk)
	if p.JKT != want || p.Alg != AlgMLDSA65 {
		t.Fatalf("jkt %s alg %s", p.JKT, p.Alg)
	}
	// chave EC com alg ML-DSA-65 e chave AKP com alg ES384: JWK
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	mixed := signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": AlgMLDSA65, "jwk": ecJWK(&k384.PublicKey)}, ecSign(k384, "SHA-384"))
	if _, err := checkAlgs([]string{AlgMLDSA65}, mixed); proofReasonOf(err) != ProofJWK {
		t.Errorf("EC com ML-DSA-65: %v", err)
	}
	mixed = signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": AlgES384, "jwk": jwk}, sign)
	if _, err := checkAlgs([]string{AlgES384, AlgMLDSA65}, mixed); proofReasonOf(err) != ProofJWK {
		t.Errorf("AKP com ES384: %v", err)
	}
	// assinatura trocada por outra chave ML-DSA
	other, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	forged := signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": AlgMLDSA65, "jwk": jwk}, func(in []byte) []byte {
		s, _ := other.Sign(nil, in, &mldsa.Options{})
		return s
	})
	if _, err := checkAlgs([]string{AlgMLDSA65}, forged); proofReasonOf(err) != ProofSignature {
		t.Errorf("ML-DSA de outra chave: %v", err)
	}
	// jwk AKP com membro privado
	priv := map[string]any{"kty": "AKP", "alg": AlgMLDSA65, "pub": jwk["pub"], "priv": b64(sk.Bytes())}
	if _, err := MLDSA65PublicKey(priv); err == nil {
		t.Error("AKP com priv aceito")
	}
}

// ST-904: troca de curva não serve para trocar de vínculo; o jkt de P-256 e o de P-384 são diferentes, então um
// token ligado a uma chave P-384 não aceita proof de uma P-256 (sem rebaixamento silencioso).
func TestProofNoDowngradeAcrossCurves(t *testing.T) {
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bound, _ := Thumbprint(ecJWK(&k384.PublicKey))
	proof := signedProof(t, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": ecJWK(&k256.PublicKey)}, ecSign(k256, "SHA-256"))
	v := NewValidator(ValidatorConfig{Clock: func() time.Time { return algsNow }})
	_, err := v.Check(DPoPRequest{DPoP: []string{proof}, Method: "GET", HTU: algsHTU, ExpectedJKT: &bound})
	if proofReasonOf(err) != ProofJKTMismatch {
		t.Fatalf("proof P-256 para token de chave P-384: %v, esperado JKT_MISMATCH", err)
	}
	if !strings.Contains(err.(*ProofError).WWWAuthenticate(), `algs="ES384 ES256"`) {
		t.Fatal("desafio sem a lista")
	}
}

func TestNewValidatorRejectsBadAlgs(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("lista inválida não entrou em pânico")
		}
	}()
	NewValidator(ValidatorConfig{Algs: []string{"ES512"}})
}
