// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// TokenError — access token recusado (401 invalid_token). Motivos: MALFORMED, ALG, UNKNOWN_KEY, SIGNATURE,
// EXPIRED, NOT_YET_VALID, ISSUER, AUDIENCE.
type TokenError struct{ Reason string }

func (e *TokenError) Error() string { return "access token recusado: " + strings.ToLower(e.Reason) }

// TokenVerifier verifica access token JWT pelo JWKS do IdP (RS256 ou ES256).
type TokenVerifier struct {
	Keys     *JwksResolver
	Issuer   string // vazio = não confere
	Audience string // vazio = não confere
	Clock    Clock
	Skew     time.Duration
}

// Verify devolve as claims verificadas.
func (t *TokenVerifier) Verify(jwt string) (map[string]any, error) {
	p := strings.Split(jwt, ".")
	if len(p) != 3 || utf16Len(jwt) > 16_384 {
		return nil, &TokenError{"MALFORMED"}
	}
	hb, e1 := decodeJavaURL(p[0])
	cb, e2 := decodeJavaURL(p[1])
	sig, e3 := decodeJavaURL(p[2])
	if e1 != nil || e2 != nil || e3 != nil {
		return nil, &TokenError{"MALFORMED"}
	}
	header, err := jsonstrict.ParseObject(string(hb))
	if err != nil {
		return nil, &TokenError{"MALFORMED"}
	}
	claims, err := jsonstrict.ParseObject(string(cb))
	if err != nil {
		return nil, &TokenError{"MALFORMED"}
	}
	alg, _ := header["alg"].(string)
	if alg != "RS256" && alg != "ES256" {
		return nil, &TokenError{"ALG"}
	}
	kid, ok := header["kid"].(string)
	if _, crit := header["crit"]; crit || !ok {
		return nil, &TokenError{"MALFORMED"}
	}
	key, err := t.Keys.Resolve(kid, alg)
	if err != nil {
		return nil, &TokenError{"UNKNOWN_KEY"}
	}
	if !verifyJWS(alg, key, p[0]+"."+p[1], sig) {
		return nil, &TokenError{"SIGNATURE"}
	}
	now := t.Clock().Unix()
	s := int64(t.Skew / time.Second)
	exp, ok := claims["exp"].(int64)
	if !ok || now > exp+s {
		return nil, &TokenError{"EXPIRED"}
	}
	if raw, has := claims["nbf"]; has {
		nbf, ok := raw.(int64)
		if !ok || now+s < nbf {
			return nil, &TokenError{"NOT_YET_VALID"}
		}
	}
	if t.Issuer != "" && claims["iss"] != t.Issuer {
		return nil, &TokenError{"ISSUER"}
	}
	if t.Audience != "" {
		ok := claims["aud"] == t.Audience
		if l, isList := claims["aud"].([]any); isList {
			for _, a := range l {
				if a == t.Audience {
					ok = true
				}
			}
		}
		if !ok {
			return nil, &TokenError{"AUDIENCE"}
		}
	}
	return claims, nil
}

func verifyJWS(alg string, key crypto.PublicKey, input string, sig []byte) bool {
	h := sha256.Sum256(javaASCII(input))
	switch k := key.(type) {
	case *rsa.PublicKey:
		return alg == "RS256" && rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
	case *ecdsa.PublicKey:
		if alg != "ES256" || len(sig) != 64 {
			return false
		}
		return ecdsa.Verify(k, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

// ErrUnknownKey — kid desconhecido ou conjunto vencido.
var ErrUnknownKey = errors.New("kid desconhecido")

type jwksEntry struct {
	family string
	key    crypto.PublicKey
}

// JwksResolver é JwksKeyResolver (BK-S7): recarga a cada refresh, nova busca por kid desconhecido no máximo
// uma vez por minRefetch, falha fechada depois de maxStaleness sem busca bem-sucedida.
type JwksResolver struct {
	mu                 sync.Mutex
	fetch              func() (string, error)
	minRefetch         time.Duration
	refresh            time.Duration
	maxStaleness       time.Duration
	clock              Clock
	keys               map[string]jwksEntry
	loaded             bool
	loadedAt           time.Time
	failedAt, unknowAt time.Time
	hasFailed, hasUnk  bool
	invalidated        bool
}

// NewJwksResolver usa refresh 5 min e maxStaleness 1 h.
func NewJwksResolver(fetch func() (string, error), minRefetch time.Duration, clock Clock) *JwksResolver {
	return &JwksResolver{fetch: fetch, minRefetch: minRefetch, refresh: 5 * time.Minute, maxStaleness: time.Hour, clock: clock}
}

// Available — houve busca bem-sucedida dentro de maxStaleness.
func (j *JwksResolver) Available() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.loaded && j.clock().Sub(j.loadedAt) <= j.maxStaleness
}

// Resolve devolve a chave do kid para o alg (RS256 ou ES256).
func (j *JwksResolver) Resolve(kid, alg string) (crypto.PublicKey, error) {
	family := "?"
	switch alg {
	case "RS256":
		family = "RSA"
	case "ES256":
		family = "EC"
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.clock()
	due := !j.loaded || j.invalidated || now.Sub(j.loadedAt) >= j.refresh
	if due && (j.invalidated || !j.hasFailed || now.Sub(j.failedAt) >= j.minRefetch) {
		j.doRefresh(now)
	}
	e, ok := j.keys[kid]
	if !ok && (!j.hasUnk || now.Sub(j.unknowAt) >= j.minRefetch) {
		j.unknowAt, j.hasUnk = now, true
		j.doRefresh(now)
		e, ok = j.keys[kid]
	}
	if !j.loaded || now.Sub(j.loadedAt) > j.maxStaleness || !ok || e.family != family {
		return nil, ErrUnknownKey
	}
	return e.key, nil
}

func (j *JwksResolver) doRefresh(now time.Time) {
	j.invalidated = false
	text, err := j.fetch()
	var keys map[string]jwksEntry
	if err == nil {
		keys, err = parseJwks(text)
	}
	if err != nil {
		j.failedAt, j.hasFailed = now, true
		return
	}
	j.keys, j.loaded, j.loadedAt, j.hasFailed = keys, true, now, false
}

func parseJwks(text string) (map[string]jwksEntry, error) {
	root, err := jsonstrict.ParseObject(text)
	if err != nil {
		return nil, err
	}
	list, ok := root["keys"].([]any)
	if !ok {
		return nil, errors.New("JWKS sem keys")
	}
	out := map[string]jwksEntry{}
	for _, o := range list {
		k, ok := o.(map[string]any)
		if !ok {
			continue
		}
		kid, ok := k["kid"].(string)
		if !ok {
			continue
		}
		if u, has := k["use"]; has && u != nil && u != "sig" {
			continue
		}
		switch k["kty"] {
		case "RSA":
			if a, has := k["alg"]; has && a != nil && a != "RS256" {
				continue
			}
			ns, ok1 := k["n"].(string)
			es, ok2 := k["e"].(string)
			if !ok1 || !ok2 {
				continue
			}
			nb, err1 := decodeJavaURL(ns)
			eb, err2 := decodeJavaURL(es)
			if err1 != nil || err2 != nil {
				continue
			}
			n := new(big.Int).SetBytes(nb)
			e := new(big.Int).SetBytes(eb)
			if n.BitLen() < 2048 || !e.IsInt64() || e.Int64() < 2 || e.Int64() > 1<<31-1 {
				continue
			}
			out[kid] = jwksEntry{"RSA", &rsa.PublicKey{N: n, E: int(e.Int64())}}
		case "EC":
			if pk, err := P256PublicKey(k); err == nil {
				out[kid] = jwksEntry{"EC", pk}
			}
		}
	}
	return out, nil
}
