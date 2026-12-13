// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package license é a chave de ativação e a medição de uso do gate (spec/suite/licensing.md, BK-LC01..LC40,
// ADR S-0049). O token de licença é um JWS compacto ES256 emitido pela Possessio e conferido offline contra a raiz
// embutida (roots.json); o Meter conta aparelhos ativos e aplicações protegidas a partir do log de decisão; o
// Manager guarda o token, renova pelo canal mTLS do sync, avisa e envia o relatório de uso.
//
// Nada aqui muda uma decisão do gate (BK-LC01): o pacote recebe registros de decisão já tomados e nunca o
// próprio gate. Licença vencida, inválida, ausente ou acima do limite só gera aviso e tira o direito ao serviço pago.
package license

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// MaxTokenBytes é o tamanho máximo do token (BK-LC03).
const MaxTokenBytes = 8 << 10

// Typ é o typ do cabeçalho do token.
const Typ = "possessio-license+jwt"

// Tiers e serviços pagos.
const (
	TierFree = "free"
	TierPaid = "paid"
)

// Features são os serviços que um token pago pode listar (BK-LC05).
var Features = map[string]bool{"feed": true, "updates": true, "console": true, "sla": true}

// Motivos de recusa do token (BK-LC04). São opacos e nunca trazem o token.
const (
	ReasonMalformed   = "license.MALFORMED"
	ReasonUnknownRoot = "license.UNKNOWN_ROOT"
	ReasonSignature   = "license.BAD_SIGNATURE"
	ReasonSchema      = "license.SCHEMA"
)

var (
	idRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	headerKeys = map[string]bool{"alg": true, "kid": true, "typ": true}
	claimKeys  = map[string]bool{"v": true, "lic": true, "sub": true, "tier": true, "iat": true, "nbf": true, "exp": true,
		"lim": true, "feat": true}
	limKeys = map[string]bool{"apps": true, "devices": true}
)

// License é um token conferido: assinatura da raiz e esquema. Validade no tempo e limites ficam com Evaluate.
type License struct {
	Token      string
	ID         string // lic
	Customer   string // sub
	Tier       string
	Issued     time.Time
	NotBefore  time.Time
	Expires    time.Time
	MaxApps    int64
	MaxDevices int64
	Features   []string
	Kid        string // raiz que assinou
}

// Has diz se o token lista o serviço f.
func (l *License) Has(f string) bool {
	for _, x := range l.Features {
		if x == f {
			return true
		}
	}
	return false
}

// RefusedError é a recusa do token, com o motivo opaco.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return e.Reason }

func refused(r string) error { return &RefusedError{Reason: r} }

// ReasonOf devolve o motivo de uma recusa de Verify.
func ReasonOf(err error) string {
	var r *RefusedError
	if errors.As(err, &r) {
		return r.Reason
	}
	return ReasonMalformed
}

var b64 = base64.RawURLEncoding.Strict()

// Verify confere o token contra as raízes: forma compacta, cabeçalho fechado, ES256 da raiz kid, payload em JSON
// canônico com o esquema fechado (BK-LC02..LC05). Não olha o relógio.
func Verify(token string, roots *Roots) (*License, error) {
	if len(token) == 0 || len(token) > MaxTokenBytes || !utf8.ValidString(token) {
		return nil, refused(ReasonMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, refused(ReasonMalformed)
	}
	hb, err1 := b64.DecodeString(parts[0])
	pb, err2 := b64.DecodeString(parts[1])
	sig, err3 := b64.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != 64 || !utf8.Valid(hb) || !utf8.Valid(pb) {
		return nil, refused(ReasonMalformed)
	}
	h, err := jsonstrict.ParseObject(string(hb))
	if err != nil || len(h) != 3 || extra(h, headerKeys) || h["alg"] != "ES256" || h["typ"] != Typ {
		return nil, refused(ReasonMalformed)
	}
	kid, _ := h["kid"].(string)
	key := roots.key(kid)
	if key == nil {
		return nil, refused(ReasonUnknownRoot)
	}
	d := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, refused(ReasonSignature)
	}
	p, err := jsonstrict.ParseObject(string(pb))
	if err != nil {
		return nil, refused(ReasonSchema)
	}
	if c, err := cpsync.Canonical(p); err != nil || c != string(pb) {
		return nil, refused(ReasonSchema)
	}
	l, ok := parseClaims(p)
	if !ok {
		return nil, refused(ReasonSchema)
	}
	l.Token, l.Kid = token, kid
	return l, nil
}

func extra(m map[string]any, allowed map[string]bool) bool {
	for k := range m {
		if !allowed[k] {
			return true
		}
	}
	return false
}

func parseClaims(p map[string]any) (*License, bool) {
	if extra(p, claimKeys) || p["v"] != int64(1) {
		return nil, false
	}
	l := &License{}
	var ok bool
	if l.ID, ok = p["lic"].(string); !ok || !idRe.MatchString(l.ID) {
		return nil, false
	}
	if l.Customer, ok = p["sub"].(string); !ok || !idRe.MatchString(l.Customer) {
		return nil, false
	}
	if l.Tier, ok = p["tier"].(string); !ok || (l.Tier != TierFree && l.Tier != TierPaid) {
		return nil, false
	}
	iat, ok1 := p["iat"].(int64)
	nbf, ok2 := p["nbf"].(int64)
	exp, ok3 := p["exp"].(int64)
	if !ok1 || !ok2 || !ok3 || iat <= 0 || nbf < iat || exp <= nbf {
		return nil, false
	}
	l.Issued, l.NotBefore, l.Expires = time.Unix(iat, 0).UTC(), time.Unix(nbf, 0).UTC(), time.Unix(exp, 0).UTC()
	lim, ok := p["lim"].(map[string]any)
	if !ok || len(lim) != 2 || extra(lim, limKeys) {
		return nil, false
	}
	if l.MaxApps, ok1 = lim["apps"].(int64); !ok1 || l.MaxApps < 1 {
		return nil, false
	}
	if l.MaxDevices, ok2 = lim["devices"].(int64); !ok2 || l.MaxDevices < 1 {
		return nil, false
	}
	feat, ok := p["feat"].([]any)
	if !ok || len(feat) > len(Features) {
		return nil, false
	}
	seen := map[string]bool{}
	for _, f := range feat {
		s, ok := f.(string)
		if !ok || !Features[s] || seen[s] {
			return nil, false
		}
		seen[s] = true
		l.Features = append(l.Features, s)
	}
	// o grátis não traz serviço pago (BK-LC05)
	if l.Tier == TierFree && len(l.Features) > 0 {
		return nil, false
	}
	return l, true
}

// Claims é o que Issue assina.
type Claims struct {
	ID, Customer, Tier         string
	Issued, NotBefore, Expires time.Time
	MaxApps, MaxDevices        int64
	Features                   []string
}

// Issue assina um token com a chave da raiz. É a mesma função que a emissão da Possessio usa; quem não tem a chave
// privada da raiz embutida não emite token aceito pelo gate distribuído.
func Issue(key *ecdsa.PrivateKey, c Claims) (string, error) {
	jwk, err := PublicJWK(&key.PublicKey)
	if err != nil {
		return "", err
	}
	kid, err := server.Thumbprint(jwk)
	if err != nil {
		return "", err
	}
	feat := make([]any, 0, len(c.Features))
	for _, f := range c.Features {
		feat = append(feat, f)
	}
	payload, err := cpsync.Canonical(map[string]any{"v": int64(1), "lic": c.ID, "sub": c.Customer, "tier": c.Tier,
		"iat": c.Issued.Unix(), "nbf": c.NotBefore.Unix(), "exp": c.Expires.Unix(), "feat": feat,
		"lim": map[string]any{"apps": c.MaxApps, "devices": c.MaxDevices}})
	if err != nil {
		return "", err
	}
	header, _ := cpsync.Canonical(map[string]any{"alg": "ES256", "kid": kid, "typ": Typ})
	input := b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString([]byte(payload))
	d := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig), nil
}

// PublicJWK é a JWK EC P-256 pública, nos quatro membros da RFC 7638.
func PublicJWK(k *ecdsa.PublicKey) (map[string]any, error) {
	p, err := k.Bytes()
	if err != nil || len(p) != 65 || p[0] != 4 {
		return nil, errors.New("license: a raiz precisa ser P-256")
	}
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(p[1:33]), "y": b64.EncodeToString(p[33:])}, nil
}
