// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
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

// TokenVerifier verifica access token JWT pelo JWKS do IdP. Algs é a lista branca de algoritmos (RFC 8725 §3.1);
// vazia vale RS256 e ES256, o comportamento de antes. Os outros aceitos são PS256 e EdDSA (Ed25519), os do perfil
// FAPI 2.0 (§5.4.1); none nunca.
type TokenVerifier struct {
	Keys     *JwksResolver
	Issuer   string // vazio = não confere
	Audience string // vazio = não confere
	Clock    Clock
	Skew     time.Duration
	Algs     map[string]bool
}

// TokenAlgs são os algoritmos de access token que o verificador sabe conferir.
var TokenAlgs = map[string]bool{"RS256": true, "PS256": true, "ES256": true, "EdDSA": true}

// DefaultTokenAlgs são os aceitos quando a configuração não escolhe.
var DefaultTokenAlgs = map[string]bool{"RS256": true, "ES256": true}

// Verify devolve as claims verificadas.
func (t *TokenVerifier) Verify(jwt string) (map[string]any, error) {
	c, _, err := t.VerifyAlg(jwt)
	return c, err
}

// VerifyAlg devolve as claims verificadas e o alg do cabeçalho, que o perfil de conformidade confere.
func (t *TokenVerifier) VerifyAlg(jwt string) (map[string]any, string, error) {
	claims, alg, err := t.verify(jwt)
	if err != nil {
		return nil, "", err
	}
	return claims, alg, nil
}

// VerifySignedJWT confere a forma do JWS compacto, o alg na lista branca, o kid e a assinatura, e devolve cabeçalho e
// claims; não olha tempo, emissor nem audiência. É o núcleo do access token e o dos SETs (RFC 8417), que não têm exp.
// Erros são *TokenError com MALFORMED, ALG, UNKNOWN_KEY ou SIGNATURE.
func VerifySignedJWT(jwt string, keys *JwksResolver, algs map[string]bool) (header, claims map[string]any, alg string, err error) {
	p := strings.Split(jwt, ".")
	if len(p) != 3 || utf16Len(jwt) > 16_384 {
		return nil, nil, "", &TokenError{"MALFORMED"}
	}
	hb, e1 := decodeJavaURL(p[0])
	cb, e2 := decodeJavaURL(p[1])
	sig, e3 := decodeJavaURL(p[2])
	if e1 != nil || e2 != nil || e3 != nil {
		return nil, nil, "", &TokenError{"MALFORMED"}
	}
	if header, err = jsonstrict.ParseObject(string(hb)); err != nil {
		return nil, nil, "", &TokenError{"MALFORMED"}
	}
	if claims, err = jsonstrict.ParseObject(string(cb)); err != nil {
		return nil, nil, "", &TokenError{"MALFORMED"}
	}
	alg, _ = header["alg"].(string)
	if len(algs) == 0 {
		algs = DefaultTokenAlgs
	}
	if !TokenAlgs[alg] || !algs[alg] {
		return nil, nil, "", &TokenError{"ALG"}
	}
	kid, ok := header["kid"].(string)
	if _, crit := header["crit"]; crit || !ok {
		return nil, nil, "", &TokenError{"MALFORMED"}
	}
	key, err := keys.Resolve(kid, alg)
	if err != nil {
		return nil, nil, "", &TokenError{"UNKNOWN_KEY"}
	}
	if !verifyJWS(alg, key, p[0]+"."+p[1], sig) {
		return nil, nil, "", &TokenError{"SIGNATURE"}
	}
	return header, claims, alg, nil
}

func (t *TokenVerifier) verify(jwt string) (map[string]any, string, error) {
	_, claims, alg, err := VerifySignedJWT(jwt, t.Keys, t.Algs)
	if err != nil {
		return nil, "", err
	}
	now := t.Clock().Unix()
	s := int64(t.Skew / time.Second)
	exp, ok := claims["exp"].(int64)
	if !ok || now > exp+s {
		return nil, "", &TokenError{"EXPIRED"}
	}
	if raw, has := claims["nbf"]; has {
		nbf, ok := raw.(int64)
		if !ok || now+s < nbf {
			return nil, "", &TokenError{"NOT_YET_VALID"}
		}
	}
	if t.Issuer != "" && claims["iss"] != t.Issuer {
		return nil, "", &TokenError{"ISSUER"}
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
			return nil, "", &TokenError{"AUDIENCE"}
		}
	}
	return claims, alg, nil
}

func verifyJWS(alg string, key crypto.PublicKey, input string, sig []byte) bool {
	h := sha256.Sum256(javaASCII(input))
	switch k := key.(type) {
	case *rsa.PublicKey:
		switch alg {
		case "RS256":
			return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
		case "PS256": // RFC 7518 §3.5: MGF1 com SHA-256 e sal do tamanho do hash
			return rsa.VerifyPSS(k, crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}) == nil
		}
		return false
	case ed25519.PublicKey:
		return alg == "EdDSA" && len(sig) == ed25519.SignatureSize && ed25519.Verify(k, javaASCII(input), sig)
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
	alg    string // o alg do JWK; vazio = qualquer um da família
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

// Resolve devolve a chave do kid para o alg (RS256, PS256, ES256 ou EdDSA). Chave com alg declarado só vale para
// ele (RFC 7517 §4.4): a chave RSA publicada para PS256 não confere um RS256.
func (j *JwksResolver) Resolve(kid, alg string) (crypto.PublicKey, error) {
	family := "?"
	switch alg {
	case "RS256", "PS256":
		family = "RSA"
	case "ES256":
		family = "EC"
	case "EdDSA":
		family = "OKP"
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
	if !j.loaded || now.Sub(j.loadedAt) > j.maxStaleness || !ok || e.family != family || e.alg != "" && e.alg != alg {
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
			alg := ""
			if a, has := k["alg"]; has && a != nil {
				if a != "RS256" && a != "PS256" {
					continue
				}
				alg = a.(string)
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
			out[kid] = jwksEntry{"RSA", alg, &rsa.PublicKey{N: n, E: int(e.Int64())}}
		case "EC":
			if a, has := k["alg"]; has && a != nil && a != "ES256" {
				continue
			}
			if pk, err := P256PublicKey(k); err == nil {
				out[kid] = jwksEntry{"EC", "", pk}
			}
		case "OKP":
			if a, has := k["alg"]; has && a != nil && a != "EdDSA" {
				continue
			}
			if pk, err := Ed25519PublicKey(k); err == nil {
				out[kid] = jwksEntry{"OKP", "", pk}
			}
		}
	}
	return out, nil
}
