// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"math/big"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// MaxProofLength é o tamanho máximo aceito para o cabeçalho DPoP; um proof típico tem cerca de 600 bytes.
const MaxProofLength = 8192

// MaxProofLengthPQ é o limite quando ML-DSA-65 está entre os algoritmos aceitos: a chave pública (1952 bytes) e
// a assinatura (3309 bytes) não cabem em 8 KiB depois do base64url. Só vale quando o operador liga o ML-DSA.
const MaxProofLengthPQ = 12288

// Algoritmos de proof DPoP (S-0064). ES384 é o preferido; ES256 segue aceito pelos aparelhos cuja chave de
// hardware só existe em P-256 (Secure Enclave, StrongBox). ML-DSA-65 (AKP, draft-ietf-cose-dilithium) só entra
// se o operador o puser na lista: nenhum SDK o emite ainda.
const (
	AlgES256   = "ES256"
	AlgES384   = "ES384"
	AlgMLDSA65 = "ML-DSA-65"
)

// DefaultProofAlgs é a lista padrão, em ordem de preferência, também anunciada em WWW-Authenticate (algs).
var DefaultProofAlgs = []string{AlgES384, AlgES256}

// ErrProofAlgs é a recusa de uma lista de algoritmos vazia, repetida ou com nome desconhecido.
var ErrProofAlgs = errors.New("lista de algoritmos DPoP inválida: só ES384, ES256 e ML-DSA-65, sem repetição")

// CheckProofAlgs confere uma lista de algoritmos configurada pelo operador.
func CheckProofAlgs(algs []string) error {
	if len(algs) == 0 {
		return ErrProofAlgs
	}
	seen := map[string]bool{}
	for _, a := range algs {
		if seen[a] || (a != AlgES256 && a != AlgES384 && a != AlgMLDSA65) {
			return ErrProofAlgs
		}
		seen[a] = true
	}
	return nil
}

// AlgsHeader é o valor do parâmetro algs de WWW-Authenticate (RFC 9449 §7.1): os nomes separados por espaço.
func AlgsHeader(algs []string) string {
	if len(algs) == 0 {
		algs = DefaultProofAlgs
	}
	return strings.Join(algs, " ")
}

// ProofReason é o motivo de recusa do proof, com os nomes do contrato (BK-S8).
type ProofReason string

const (
	ProofMissing     ProofReason = "MISSING"
	ProofMultiple    ProofReason = "MULTIPLE"
	ProofMalformed   ProofReason = "MALFORMED"
	ProofTyp         ProofReason = "TYP"
	ProofAlg         ProofReason = "ALG"
	ProofJWK         ProofReason = "JWK"
	ProofSignature   ProofReason = "SIGNATURE"
	ProofHTM         ProofReason = "HTM"
	ProofHTU         ProofReason = "HTU"
	ProofIAT         ProofReason = "IAT"
	ProofNonce       ProofReason = "NONCE"
	ProofJTI         ProofReason = "JTI"
	ProofATH         ProofReason = "ATH"
	ProofJKTMismatch ProofReason = "JKT_MISMATCH"
)

// ProofError é a recusa do proof. A mensagem traz só o motivo, nunca o proof. Algs é a lista anunciada no
// desafio; vazia, vale DefaultProofAlgs.
type ProofError struct {
	Reason ProofReason
	Algs   []string
}

func (e *ProofError) Error() string {
	return "proof DPoP recusado: " + strings.ToLower(string(e.Reason))
}

// WWWAuthenticate é o valor de WWW-Authenticate para o servidor de recurso (401).
func (e *ProofError) WWWAuthenticate() string {
	code := "invalid_dpop_proof"
	switch e.Reason {
	case ProofNonce:
		code = "use_dpop_nonce"
	case ProofMissing:
		code = "invalid_token"
	}
	return `DPoP error="` + code + `", algs="` + AlgsHeader(e.Algs) + `"`
}

func pfail(r ProofReason) error { return &ProofError{Reason: r} }

// DPoPRequest — todos os valores do cabeçalho DPoP, método, htu público, token (opcional) e cnf.jkt (opcional).
type DPoPRequest struct {
	DPoP        []string
	Method      string
	HTU         string
	AccessToken *string
	ExpectedJKT *string
}

// ValidatedProof é o proof aceito. Alg é o algoritmo do proof, para a telemetria da transição (BK-CA04).
type ValidatedProof struct {
	JKT   string
	JTI   string
	IAT   int64
	Nonce *string
	Alg   string
}

// ReplayCache grava (jkt, jti) atômico; false se já visto na janela.
type ReplayCache interface {
	FirstSeen(jkt, jti string, ttl time.Duration) (bool, error)
}

// NonceVerifier diz se o nonce é válido agora.
type NonceVerifier interface{ IsValid(nonce string) bool }

// Clock devolve o instante atual.
type Clock func() time.Time

// Tetos do prazo de uma prova na configuração do gate. São também os padrões.
const (
	MaxProofAge  = 300 * time.Second
	MaxProofSkew = 60 * time.Second
)

// ValidatorConfig — padrões iat até 300 s no passado e 60 s no futuro, nonce opcional. Algs é a lista de
// algoritmos aceitos; vazia, vale DefaultProofAlgs (ES384 e ES256).
type ValidatorConfig struct {
	Algs         []string
	Clock        Clock
	MaxAge       time.Duration
	ClockSkew    time.Duration
	Replay       ReplayCache
	Nonces       NonceVerifier
	RequireNonce bool
}

// Validator valida proofs DPoP (RFC 9449 §4.3) na ordem da especificação. Aceita os algoritmos de Algs; a curva
// e o tamanho da assinatura vêm do alg, e a chave do proof precisa ser exatamente dessa curva. Seguro para uso
// concorrente.
type Validator struct {
	c        ValidatorConfig
	accepted map[string]bool
	maxLen   int
}

// NewValidator monta o validador; requireNonce exige um NonceVerifier.
func NewValidator(c ValidatorConfig) *Validator {
	if c.Clock == nil {
		c.Clock = time.Now
	}
	if c.MaxAge == 0 {
		c.MaxAge = MaxProofAge
	}
	if c.ClockSkew == 0 {
		c.ClockSkew = MaxProofSkew
	}
	if c.Replay == nil {
		c.Replay = NewMemoryReplayCache(c.Clock)
	}
	if c.RequireNonce && c.Nonces == nil {
		panic("requireNonce exige um NonceVerifier")
	}
	if len(c.Algs) == 0 {
		c.Algs = DefaultProofAlgs
	}
	if err := CheckProofAlgs(c.Algs); err != nil {
		panic(err.Error())
	}
	c.Algs = append([]string(nil), c.Algs...)
	v := &Validator{c: c, accepted: map[string]bool{}, maxLen: MaxProofLength}
	for _, a := range c.Algs {
		v.accepted[a] = true
		if a == AlgMLDSA65 {
			v.maxLen = MaxProofLengthPQ
		}
	}
	return v
}

// Algs é a lista de algoritmos aceitos, em ordem de preferência; sem validador, a padrão.
func (v *Validator) Algs() []string {
	if v == nil {
		return append([]string(nil), DefaultProofAlgs...)
	}
	return append([]string(nil), v.c.Algs...)
}

// Validate faz Check e grava o jti.
func (v *Validator) Validate(req DPoPRequest) (*ValidatedProof, error) {
	p, err := v.Check(req)
	if err != nil {
		return nil, err
	}
	fresh, err := v.Record(p)
	if err != nil {
		return nil, err
	}
	if !fresh {
		return nil, pfail(ProofJTI)
	}
	return p, nil
}

// Record grava o jti do proof; false se ele já tinha sido visto na janela.
func (v *Validator) Record(p *ValidatedProof) (bool, error) {
	// O prazo do proof é contado em segundos inteiros e o do cache em milissegundos a partir de agora: sem o
	// segundo a mais, a entrada podia vencer até 999 ms antes de o proof deixar de ser aceito.
	// Nunca menos que o teto: o prazo pode aumentar numa recarga, ou ser maior em outro gate que usa o mesmo cache, e
	// uma prova usada com o prazo curto ainda seria aceita com o longo.
	window := max(v.c.MaxAge+v.c.ClockSkew, MaxProofAge+MaxProofSkew)
	return v.c.Replay.FirstSeen(p.JKT, p.JTI, window+time.Second)
}

// Check faz todas as checagens de Validate sem gravar o jti (o gate grava só no fim, BK-E21).
func (v *Validator) Check(req DPoPRequest) (*ValidatedProof, error) {
	p, err := v.check(req)
	if pe, ok := err.(*ProofError); ok {
		pe.Algs = v.c.Algs
	}
	return p, err
}

func (v *Validator) check(req DPoPRequest) (*ValidatedProof, error) {
	// 1. exatamente um cabeçalho DPoP, JWT bem formado
	if len(req.DPoP) == 0 {
		return nil, pfail(ProofMissing)
	}
	if len(req.DPoP) > 1 || strings.IndexByte(req.DPoP[0], ',') >= 0 {
		return nil, pfail(ProofMultiple)
	}
	jwt := owsTrim(req.DPoP[0])
	if utf16Len(jwt) > v.maxLen {
		return nil, pfail(ProofMalformed)
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, pfail(ProofMalformed)
	}
	hb, err1 := decodeStrictAlphabet(parts[0])
	pb, err2 := decodeStrictAlphabet(parts[1])
	sig, err3 := decodeStrictAlphabet(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, pfail(ProofMalformed)
	}
	header, err := jsonstrict.ParseObject(string(hb))
	if err != nil {
		return nil, pfail(ProofMalformed)
	}
	payload, err := jsonstrict.ParseObject(string(pb))
	if err != nil {
		return nil, pfail(ProofMalformed)
	}
	if _, has := header["crit"]; has {
		return nil, pfail(ProofMalformed)
	}

	// 2. typ e alg
	if header["typ"] != "dpop+jwt" {
		return nil, pfail(ProofTyp)
	}
	alg, _ := header["alg"].(string)
	if !v.accepted[alg] {
		return nil, pfail(ProofAlg)
	}

	// 3. jwk público da curva que o alg fixa, e assinatura
	if reason := verifyProofSignature(alg, header["jwk"], parts[0]+"."+parts[1], sig); reason != "" {
		return nil, pfail(reason)
	}

	// 4. htm e htu
	if htm, ok := payload["htm"].(string); !ok || strings.ToUpper(req.Method) != htm {
		return nil, pfail(ProofHTM)
	}
	htu, ok := payload["htu"].(string)
	if !ok {
		return nil, pfail(ProofHTU)
	}
	a, errA := NormalizeHTU(htu)
	b, errB := NormalizeHTU(req.HTU)
	if errA != nil || errB != nil || a != b {
		return nil, pfail(ProofHTU)
	}

	// 5. iat dentro da janela
	iat, ok := payload["iat"].(int64)
	if !ok {
		return nil, pfail(ProofIAT)
	}
	now := v.c.Clock().Unix()
	if iat < now-int64(v.c.MaxAge/time.Second) || iat > now+int64(v.c.ClockSkew/time.Second) {
		return nil, pfail(ProofIAT)
	}

	// 6. nonce
	var nonce *string
	if raw, has := payload["nonce"]; has && raw != nil {
		s, ok := raw.(string)
		if !ok {
			return nil, pfail(ProofNonce)
		}
		nonce = &s
	}
	if v.c.RequireNonce && nonce == nil {
		return nil, pfail(ProofNonce)
	}
	if nonce != nil && v.c.Nonces != nil && !v.c.Nonces.IsValid(*nonce) {
		return nil, pfail(ProofNonce)
	}

	// 7. formato do jti
	jti, ok := payload["jti"].(string)
	if !ok || utf16Len(jti) < 8 || utf16Len(jti) > 128 {
		return nil, pfail(ProofMalformed)
	}

	// 8. ath e vínculo com cnf.jkt, antes de gravar o jti
	if req.AccessToken != nil {
		ath, ok := payload["ath"].(string)
		if !ok || !constantTimeEquals(ath, Ath(*req.AccessToken)) {
			return nil, pfail(ProofATH)
		}
	}
	jkt, err := Thumbprint(header["jwk"].(map[string]any))
	if err != nil {
		return nil, pfail(ProofJWK)
	}
	if req.ExpectedJKT != nil && !constantTimeEquals(jkt, *req.ExpectedJKT) {
		return nil, pfail(ProofJKTMismatch)
	}
	return &ValidatedProof{JKT: jkt, JTI: jti, IAT: iat, Nonce: nonce, Alg: alg}, nil
}

// verifyProofSignature importa a chave da curva do alg e confere a assinatura; devolve o motivo da recusa ou "".
func verifyProofSignature(alg string, jwk any, input string, sig []byte) ProofReason {
	if alg == AlgMLDSA65 {
		key, err := MLDSA65PublicKey(jwk)
		if err != nil {
			return ProofJWK
		}
		if len(sig) != mldsa65SignatureSize || mldsa.Verify(key, javaASCII(input), sig, nil) != nil {
			return ProofSignature
		}
		return ""
	}
	key, err := ECPublicKeyFor(alg, jwk)
	if err != nil {
		return ProofJWK
	}
	if !VerifyES(alg, key, input, sig) {
		return ProofSignature
	}
	return ""
}

const mldsa65SignatureSize = 3309

// VerifyES confere uma assinatura JWS ECDSA R||S: ES256 tem 64 bytes sobre SHA-256 e ES384 tem 96 bytes sobre
// SHA-384. A chave precisa ser da curva do alg; outra combinação é recusada.
func VerifyES(alg string, key *ecdsa.PublicKey, input string, sig []byte) bool {
	if key == nil {
		return false
	}
	var digest []byte
	var size int
	switch {
	case alg == AlgES256 && key.Curve == elliptic.P256():
		h := sha256.Sum256(javaASCII(input))
		digest, size = h[:], 32
	case alg == AlgES384 && key.Curve == elliptic.P384():
		h := sha512.Sum384(javaASCII(input))
		digest, size = h[:], 48
	default:
		return false
	}
	if len(sig) != 2*size {
		return false
	}
	r := new(big.Int).SetBytes(sig[:size])
	s := new(big.Int).SetBytes(sig[size:])
	return ecdsa.Verify(key, digest, r, s)
}

// MemoryReplayCache é o cache de replay de um nó só (ou testes).
type MemoryReplayCache struct {
	mu    sync.Mutex
	seen  map[string]int64
	clock Clock
}

// NewMemoryReplayCache cria o cache.
func NewMemoryReplayCache(clock Clock) *MemoryReplayCache {
	if clock == nil {
		clock = time.Now
	}
	return &MemoryReplayCache{seen: map[string]int64{}, clock: clock}
}

// FirstSeen grava (jkt, jti) com prazo ttl.
func (m *MemoryReplayCache) FirstSeen(jkt, jti string, ttl time.Duration) (bool, error) {
	now := m.clock().UnixMilli()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.seen) > 100_000 {
		for k, exp := range m.seen {
			if exp <= now {
				delete(m.seen, k)
			}
		}
	}
	k := jkt + " " + jti
	if old, ok := m.seen[k]; ok && old > now {
		return false, nil
	}
	m.seen[k] = now + ttl.Milliseconds()
	return true, nil
}
