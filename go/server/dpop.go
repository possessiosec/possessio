// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"math/big"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// MaxProofLength é o tamanho máximo aceito para o cabeçalho DPoP; um proof típico tem cerca de 600 bytes.
const MaxProofLength = 8192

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

// ProofError é a recusa do proof. A mensagem traz só o motivo, nunca o proof.
type ProofError struct{ Reason ProofReason }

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
	return `DPoP error="` + code + `", algs="ES256"`
}

func pfail(r ProofReason) error { return &ProofError{r} }

// DPoPRequest — todos os valores do cabeçalho DPoP, método, htu público, token (opcional) e cnf.jkt (opcional).
type DPoPRequest struct {
	DPoP        []string
	Method      string
	HTU         string
	AccessToken *string
	ExpectedJKT *string
}

// ValidatedProof é o proof aceito.
type ValidatedProof struct {
	JKT   string
	JTI   string
	IAT   int64
	Nonce *string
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

// ValidatorConfig — padrões iat até 300 s no passado e 60 s no futuro, nonce opcional.
type ValidatorConfig struct {
	Clock        Clock
	MaxAge       time.Duration
	ClockSkew    time.Duration
	Replay       ReplayCache
	Nonces       NonceVerifier
	RequireNonce bool
}

// Validator valida proofs DPoP (RFC 9449 §4.3) na ordem da especificação. Só ES256. Seguro para uso concorrente.
type Validator struct{ c ValidatorConfig }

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
	return &Validator{c}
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
	// 1. exatamente um cabeçalho DPoP, JWT bem formado
	if len(req.DPoP) == 0 {
		return nil, pfail(ProofMissing)
	}
	if len(req.DPoP) > 1 || strings.IndexByte(req.DPoP[0], ',') >= 0 {
		return nil, pfail(ProofMultiple)
	}
	jwt := owsTrim(req.DPoP[0])
	if utf16Len(jwt) > MaxProofLength {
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
	if header["alg"] != "ES256" {
		return nil, pfail(ProofAlg)
	}

	// 3. jwk público P-256 e assinatura
	key, err := P256PublicKey(header["jwk"])
	if err != nil {
		return nil, pfail(ProofJWK)
	}
	if len(sig) != 64 || !verifyES256(key, parts[0]+"."+parts[1], sig) {
		return nil, pfail(ProofSignature)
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
	return &ValidatedProof{JKT: jkt, JTI: jti, IAT: iat, Nonce: nonce}, nil
}

// verifyES256: assinatura R||S de 64 bytes sobre a entrada ASCII.
func verifyES256(key *ecdsa.PublicKey, input string, sig []byte) bool {
	h := sha256.Sum256(javaASCII(input))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	return ecdsa.Verify(key, h[:], r, s)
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
