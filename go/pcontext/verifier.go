// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package pcontext é o verificador do Possessio-Context no backend (BK-X11):
// assinatura ES256 contra o JWKS do gate, typ, iss, aud, vida de no máximo 30 s, janela com tolerância, htm e htu
// da requisição que o backend recebeu, e jti repetido recusado dentro da vida da asserção.
// Modelo: formal/PossessioFormal/Suite/Context.lean.
package pcontext

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// MaxLifetime é a vida máxima aceita (BK-X10).
const MaxLifetime = 30

// MaxLength é o tamanho máximo do cabeçalho.
const MaxLength = 8192

// Error tem o motivo do contrato: MISSING, MULTIPLE, MALFORMED, TYP, ALG, UNKNOWN_KEY, SIGNATURE, ISSUER, AUDIENCE,
// LIFETIME, EXPIRED, NOT_YET_VALID, HTM, HTU, JTI, CHECKS; e HQ e BH em CheckBinding.
type Error struct{ Reason string }

func (e *Error) Error() string { return "Possessio-Context recusado: " + strings.ToLower(e.Reason) }

func fail(r string) error { return &Error{r} }

// Verifier confere o Possessio-Context. Replay deve ser compartilhado entre os nós do backend.
type Verifier struct {
	Keys     *server.JwksResolver
	Issuer   string
	Audience string
	Clock    server.Clock
	Skew     time.Duration // padrão 5 s
	Replay   server.ReplayCache
	// AcceptFailedChecks devolve também a asserção com checks "failed" (pedido repassado em monitor ou off com
	// checagem recusada). Nela jkt, sub e device_id são o que o cliente apresentou, não o que o gate conferiu.
	// Só para quem mede o monitor; quem autoriza por identidade deixa falso.
	AcceptFailedChecks bool
}

// Verify devolve as claims da asserção. Sem AcceptFailedChecks, a asserção que não traz checks "passed" é
// recusada com CHECKS: a identidade dela não foi conferida pelo gate.
func (v *Verifier) Verify(headerValues []string, method, publicHTU string) (map[string]any, error) {
	if len(headerValues) == 0 {
		return nil, fail("MISSING")
	}
	if len(headerValues) > 1 || strings.IndexByte(headerValues[0], ',') >= 0 {
		return nil, fail("MULTIPLE")
	}
	jws := strings.TrimSpace(headerValues[0])
	if len(jws) > MaxLength {
		return nil, fail("MALFORMED")
	}
	p := strings.Split(jws, ".")
	if len(p) != 3 || p[0] == "" || p[1] == "" || p[2] == "" {
		return nil, fail("MALFORMED")
	}
	hb, e1 := b64(p[0])
	cb, e2 := b64(p[1])
	sig, e3 := b64(p[2])
	if e1 != nil || e2 != nil || e3 != nil {
		return nil, fail("MALFORMED")
	}
	header, e1 := jsonstrict.ParseObject(string(hb))
	claims, e2 := jsonstrict.ParseObject(string(cb))
	if e1 != nil || e2 != nil {
		return nil, fail("MALFORMED")
	}
	iat, okI := claims["iat"].(int64)
	exp, okE := claims["exp"].(int64)
	jti, okJ := claims["jti"].(string)
	kid, okK := header["kid"].(string)
	if _, crit := header["crit"]; crit || !okI || !okE || !okJ || jti == "" || !okK {
		return nil, fail("MALFORMED")
	}
	if header["typ"] != "possessio-context+jwt" {
		return nil, fail("TYP")
	}
	if header["alg"] != "ES256" {
		return nil, fail("ALG")
	}
	key, err := v.Keys.Resolve(kid, "ES256")
	if err != nil {
		return nil, fail("UNKNOWN_KEY")
	}
	ek, ok := key.(*ecdsa.PublicKey)
	if !ok || len(sig) != 64 {
		return nil, fail("SIGNATURE")
	}
	h := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if !ecdsa.Verify(ek, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, fail("SIGNATURE")
	}
	if claims["iss"] != v.Issuer {
		return nil, fail("ISSUER")
	}
	if claims["aud"] != v.Audience {
		return nil, fail("AUDIENCE")
	}
	if exp < iat || exp-iat > MaxLifetime {
		return nil, fail("LIFETIME")
	}
	skew := int64(v.Skew / time.Second)
	if v.Skew == 0 {
		skew = 5
	}
	now := v.Clock().Unix()
	if now > exp+skew {
		return nil, fail("EXPIRED")
	}
	if iat > now+skew {
		return nil, fail("NOT_YET_VALID")
	}
	if htm, _ := claims["htm"].(string); method == "" || strings.ToUpper(method) != htm {
		return nil, fail("HTM")
	}
	htu, _ := claims["htu"].(string)
	a, errA := server.NormalizeHTU(htu)
	b, errB := server.NormalizeHTU(publicHTU)
	if htu == "" || errA != nil || errB != nil || a != b {
		return nil, fail("HTU")
	}
	// jti lembrado até exp + tolerância: depois disso o tempo já recusa (context_cache_ttl_suffices)
	ttl := exp + skew - now + 1
	if ttl < 1 {
		ttl = 1
	}
	fresh, err := v.Replay.FirstSeen("possessio-context", jti, time.Duration(ttl)*time.Second)
	if err != nil || !fresh {
		return nil, fail("JTI")
	}
	if !v.AcceptFailedChecks && !ChecksPassed(claims) {
		return nil, fail("CHECKS")
	}
	return claims, nil
}

// ChecksPassed diz se o gate repassou o pedido com todas as checagens aprovadas. É falso quando a asserção
// traz checks "failed" (pedido repassado em monitor ou off com checagem recusada: jkt e sub são o que o
// cliente apresentou) e também quando o claim falta, que é o caso de um gate anterior a este claim.
func ChecksPassed(claims map[string]any) bool { return claims["checks"] == "passed" }

// b64 aceita base64url com ou sem padding.
func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}
