// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"crypto/ecdsa"
	"encoding/base64"

	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/server"
)

// Algoritmos de assinatura do bundle (S-0064). O tipo da chave fixa o alg: uma chave P-256 só assina ES256, uma
// P-384 só ES384 e uma composta só AlgHybrid; o alg do cabeçalho precisa ser o da chave (BK-CA08).
const (
	AlgES256 = "ES256"
	AlgES384 = "ES384"
	// AlgHybrid é a assinatura composta ML-DSA-65 + Ed25519 da RFC 10073 (id-MLDSA65-Ed25519-SHA512), a mesma
	// das outras assinaturas internas da suíte (S-0057). A chave vai num JWK AKP com alg e pub (1984 bytes).
	AlgHybrid = pqc.Name
	// hybridContext separa o domínio desta assinatura das outras compostas da suíte.
	hybridContext = "possessio-cp+jws"
)

// DefaultSignatureAlgs vale quando o piso não traz signatureAlgs: as duas curvas, sem a composta.
var DefaultSignatureAlgs = []string{AlgES384, AlgES256}

// signingKey é uma chave fixada ou delegada do plano de controle.
type signingKey struct {
	alg string
	ec  *ecdsa.PublicKey
	pq  *pqc.PublicKey
}

// sigSize é o tamanho exato da assinatura do alg.
func sigSize(alg string) int {
	switch alg {
	case AlgES256:
		return 64
	case AlgES384:
		return 96
	case AlgHybrid:
		return pqc.SignatureSize
	}
	return -1
}

func (k *signingKey) verify(input string, sig []byte) bool {
	if k == nil || len(sig) != sigSize(k.alg) {
		return false
	}
	if k.alg == AlgHybrid {
		return pqc.Verify(k.pq, []byte(input), hybridContext, sig)
	}
	return server.VerifyES(k.alg, k.ec, input, sig)
}

// keyFromJWK lê a chave pública do JWK (sem kid) e devolve a chave, com o alg que o tipo fixa, e o thumbprint.
// EC P-256 e P-384 (kty, crv, x, y) ou AKP composta (kty, alg, pub). algs é a lista do piso: chave de alg fora
// dela é recusada.
func keyFromJWK(jwk map[string]any, algs map[string]bool) (*signingKey, string, bool) {
	k := &signingKey{}
	switch jwk["kty"] {
	case "EC":
		if len(jwk) != 4 || extra(jwk, set("kty", "crv", "x", "y")) {
			return nil, "", false
		}
		switch jwk["crv"] {
		case "P-256":
			k.alg = AlgES256
		case "P-384":
			k.alg = AlgES384
		default:
			return nil, "", false
		}
		ec, err := server.ECPublicKeyFor(k.alg, jwk)
		if err != nil {
			return nil, "", false
		}
		k.ec = ec
	case "AKP":
		if len(jwk) != 3 || extra(jwk, set("kty", "alg", "pub")) || jwk["alg"] != AlgHybrid {
			return nil, "", false
		}
		s, ok := jwk["pub"].(string)
		if !ok {
			return nil, "", false
		}
		b, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil || base64.RawURLEncoding.EncodeToString(b) != s {
			return nil, "", false
		}
		pq, err := pqc.NewPublicKey(b)
		if err != nil {
			return nil, "", false
		}
		k.alg, k.pq = AlgHybrid, pq
	default:
		return nil, "", false
	}
	if !algs[k.alg] {
		return nil, "", false
	}
	tp, err := server.Thumbprint(jwk)
	if err != nil {
		return nil, "", false
	}
	return k, tp, true
}

// checkAlgs confere a lista do piso: não vazia, sem repetição, só os três nomes.
func checkAlgs(list []string) (map[string]bool, bool) {
	if len(list) == 0 {
		return nil, false
	}
	out := map[string]bool{}
	for _, a := range list {
		if out[a] || (a != AlgES256 && a != AlgES384 && a != AlgHybrid) {
			return nil, false
		}
		out[a] = true
	}
	return out, true
}
