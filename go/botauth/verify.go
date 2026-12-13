// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package botauth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"sync/atomic"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Tag é o valor do parâmetro tag que marca uma assinatura de agente (Web Bot Auth).
const Tag = "web-bot-auth"

// MaxHeaderBytes é o teto de cada cabeçalho de assinatura; acima disso a conferência recusa (MALFORMED).
const MaxHeaderBytes = 8 << 10

// Status é o resultado da conferência.
type Status string

const (
	Absent   Status = "absent"   // nenhuma assinatura de agente no pedido
	Verified Status = "verified" // assinatura conferida com uma chave do diretório
	Invalid  Status = "invalid"  // diz ser agente, mas não conferiu
)

// Motivos de Invalid; vão para o log de decisão.
const (
	ReasonMalformed     = "MALFORMED"
	ReasonAmbiguous     = "AMBIGUOUS"
	ReasonAgentMissing  = "AGENT_MISSING"
	ReasonAgentUnknown  = "AGENT_UNKNOWN"
	ReasonKeyUnknown    = "KEY_UNKNOWN"
	ReasonComponents    = "COMPONENTS"
	ReasonTime          = "TIME"
	ReasonAlg           = "ALG"
	ReasonSignature     = "SIGNATURE"
	ReasonReplay        = "REPLAY"
	ReasonUnavailable   = "UNAVAILABLE"
	ReasonKeyNotCurrent = "KEY_NOT_CURRENT"
)

// Request é o que a conferência vê: método, autoridade, caminho cru com a query e cabeçalhos em minúsculas.
type Request struct {
	Method, Authority, RawPath string
	Headers                    map[string][]string
}

// Result diz quem é o agente quando conferiu. Agent vazio fora de Verified, a não ser o endereço declarado em
// Invalid (para o operador ver quem diz ser quem), que nunca vale como identidade.
type Result struct {
	Status Status
	Agent  string
	Reason string
}

// Config da conferência.
type Config struct {
	Clock  server.Clock
	Replay server.ReplayCache // obrigatório: a mesma assinatura só vale uma vez
	MaxAge time.Duration      // idade máxima de created (padrão e teto 5 min)
	Skew   time.Duration      // folga de relógio (padrão 30 s, teto 60 s)
}

// Verifier confere assinaturas de agentes contra o diretório carregado. Seguro para uso concorrente; o diretório
// troca inteiro com SetDirectory.
type Verifier struct {
	cfg Config
	dir atomic.Pointer[Directory]
}

// New monta o verificador.
func New(c Config, d *Directory) (*Verifier, error) {
	if c.Clock == nil || c.Replay == nil {
		return nil, errors.New("botauth: relógio e cache de reuso são obrigatórios")
	}
	if c.MaxAge <= 0 || c.MaxAge > 5*time.Minute {
		c.MaxAge = 5 * time.Minute
	}
	if c.Skew <= 0 || c.Skew > time.Minute {
		c.Skew = 30 * time.Second
	}
	v := &Verifier{cfg: c}
	v.dir.Store(d)
	return v, nil
}

// SetDirectory troca o diretório (recarga do arquivo).
func (v *Verifier) SetDirectory(d *Directory) { v.dir.Store(d) }

func invalid(reason, agent string) Result {
	return Result{Status: Invalid, Reason: reason, Agent: agent}
}

func header(h map[string][]string, name string) (string, bool, bool) {
	vals := h[name]
	if len(vals) == 0 {
		return "", false, true
	}
	v := strings.Join(vals, ", ")
	if len(v) > MaxHeaderBytes {
		return "", true, false
	}
	return v, true, true
}

// Check confere o pedido. Nunca entra em pânico para fora: falha interna vira Invalid MALFORMED.
func (v *Verifier) Check(r Request) (res Result) {
	defer func() {
		if p := recover(); p != nil {
			res = invalid(ReasonMalformed, "")
		}
	}()
	in, hasIn, ok1 := header(r.Headers, "signature-input")
	sig, hasSig, ok2 := header(r.Headers, "signature")
	if !hasIn && !hasSig {
		return Result{Status: Absent}
	}
	if !ok1 || !ok2 {
		return invalid(ReasonMalformed, "") // cabeçalho acima do teto: diz algo, mas não vale nada
	}
	inputs, err := parseDict(in)
	if err != nil {
		if hasIn && !strings.Contains(in, Tag) {
			return Result{Status: Absent} // assinatura de outro uso (ex.: a do navegador) que nem cita a tag
		}
		return invalid(ReasonMalformed, "")
	}
	// só as assinaturas marcadas como de agente interessam; a do navegador (S-0046) e outras seguem o caminho delas
	var label string
	var params member
	for _, m := range inputs {
		if !m.inner {
			continue
		}
		if t, ok := paramOf(m.par, "tag"); ok && t.k == kString && t.s == Tag {
			if label != "" {
				return invalid(ReasonAmbiguous, "")
			}
			label, params = m.key, m
		}
	}
	if label == "" {
		return Result{Status: Absent}
	}
	sigs, err := parseDict(sig)
	if err != nil {
		return invalid(ReasonMalformed, "")
	}
	var sigBytes []byte
	for _, m := range sigs {
		if m.key == label {
			if m.inner || m.it.k != kBytes || len(m.it.par) != 0 {
				return invalid(ReasonMalformed, "")
			}
			sigBytes = m.it.b
		}
	}
	if sigBytes == nil {
		return invalid(ReasonMalformed, "")
	}
	agent, agentValue, legacy, reason := v.agent(r.Headers, label)
	if reason != "" {
		return invalid(reason, "")
	}
	base, reason := v.base(r, params, label, agentValue, legacy)
	if reason != "" {
		return invalid(reason, agent)
	}
	created, ok1 := intParam(params.par, "created")
	expires, ok2 := intParam(params.par, "expires")
	keyid, ok3 := strParam(params.par, "keyid")
	if !ok1 || !ok2 || !ok3 || expires <= created {
		return invalid(ReasonMalformed, agent)
	}
	now := v.cfg.Clock()
	c, e := time.Unix(created, 0), time.Unix(expires, 0)
	if c.After(now.Add(v.cfg.Skew)) || now.Sub(c) > v.cfg.MaxAge+v.cfg.Skew || !now.Before(e.Add(v.cfg.Skew)) {
		return invalid(ReasonTime, agent)
	}
	d := v.dir.Load()
	if !d.Knows(agent) {
		return invalid(ReasonAgentUnknown, agent)
	}
	key, ok := d.Lookup(agent, keyid)
	if !ok {
		return invalid(ReasonKeyUnknown, agent)
	}
	if (!key.NotBefore.IsZero() && now.Before(key.NotBefore)) || (!key.NotAfter.IsZero() && !now.Before(key.NotAfter)) {
		return invalid(ReasonKeyNotCurrent, agent)
	}
	if alg, ok := strParam(params.par, "alg"); ok && Alg(alg) != key.Alg {
		return invalid(ReasonAlg, agent)
	}
	if !verify(key, []byte(base), sigBytes) {
		return invalid(ReasonSignature, agent)
	}
	// a mesma assinatura só vale uma vez dentro da janela em que seria aceita; a chave de reuso usa a forma
	// canônica, porque a ECDSA (r, s) também confere como (r, n−s)
	sum := sha256.Sum256(canonicalSig(key.Alg, sigBytes))
	ttl := v.cfg.MaxAge + 2*v.cfg.Skew
	first, err := v.cfg.Replay.FirstSeen("wba:"+agent, hex.EncodeToString(sum[:]), ttl)
	if err != nil {
		return invalid(ReasonUnavailable, agent)
	}
	if !first {
		return invalid(ReasonReplay, agent)
	}
	return Result{Status: Verified, Agent: agent}
}

// agent lê o Signature-Agent do rótulo. Forma de dicionário (a atual) ou, só com uma assinatura de agente, a
// string antiga. Devolve o endereço normalizado e o valor que entra na base.
func (v *Verifier) agent(h map[string][]string, label string) (agent, value string, legacy bool, reason string) {
	raw, has, ok := header(h, "signature-agent")
	if !has {
		return "", "", false, ReasonAgentMissing
	}
	if !ok {
		return "", "", false, ReasonMalformed
	}
	if s, err := parseString(raw); err == nil {
		a, err := NormalizeAgent(s)
		if err != nil {
			return "", "", false, ReasonMalformed
		}
		return a, strings.Trim(raw, " "), true, ""
	}
	members, err := parseDict(raw)
	if err != nil {
		return "", "", false, ReasonMalformed
	}
	for _, m := range members {
		if m.key != label {
			continue
		}
		if m.inner || m.it.k != kString || len(m.it.par) != 0 { // membro com parâmetro: o rascunho manda ignorar
			return "", "", false, ReasonAgentMissing
		}
		a, err := NormalizeAgent(m.it.s)
		if err != nil {
			return "", "", false, ReasonMalformed
		}
		return a, m.it.serialize(), false, ""
	}
	return "", "", false, ReasonAgentMissing
}

// base monta a base da assinatura (RFC 9421 2.5) só com componentes conhecidos. Precisa cobrir a autoridade
// (ou a URI inteira) e o Signature-Agent do rótulo; qualquer componente fora da lista recusa.
func (v *Verifier) base(r Request, params member, label, agentValue string, legacy bool) (string, string) {
	authority, ok := normAuthority(r.Authority)
	if !ok {
		return "", ReasonMalformed
	}
	path, query, _ := strings.Cut(r.RawPath, "?")
	if path == "" {
		path = "/"
	}
	var b strings.Builder
	seen := map[string]bool{}
	var hasAuthority, hasAgent bool
	for _, it := range params.list {
		if it.k != kString {
			return "", ReasonComponents
		}
		id := it.serialize()
		if seen[id] {
			return "", ReasonComponents
		}
		seen[id] = true
		var val string
		switch {
		case len(it.par) == 0 && it.s == "@authority":
			val, hasAuthority = authority, true
		case len(it.par) == 0 && it.s == "@method":
			val = strings.ToUpper(r.Method)
		case len(it.par) == 0 && it.s == "@path":
			val = path
		case len(it.par) == 0 && it.s == "@query":
			val = "?" + query
		case len(it.par) == 0 && it.s == "@target-uri":
			val, hasAuthority = "https://"+authority+r.RawPath, true
		case it.s == "signature-agent" && !legacy && len(it.par) == 1 && it.par[0].key == "key" &&
			it.par[0].val.k == kString && it.par[0].val.s == label:
			val, hasAgent = agentValue, true
		case it.s == "signature-agent" && legacy && len(it.par) == 0:
			val, hasAgent = agentValue, true
		default:
			return "", ReasonComponents
		}
		if strings.ContainsAny(val, "\r\n") {
			return "", ReasonMalformed
		}
		b.WriteString(id + ": " + val + "\n")
	}
	if !hasAuthority || !hasAgent {
		return "", ReasonComponents
	}
	b.WriteString(`"@signature-params": ` + serializeInner(params))
	return b.String(), ""
}

func normAuthority(a string) (string, bool) {
	a = strings.ToLower(strings.TrimSpace(a))
	if a == "" || len(a) > 255 || strings.ContainsAny(a, " /\\@\r\n\t") {
		return "", false
	}
	return strings.TrimSuffix(a, ":443"), true
}

func intParam(ps []param, k string) (int64, bool) {
	v, ok := paramOf(ps, k)
	return v.n, ok && v.k == kInt
}

func strParam(ps []param, k string) (string, bool) {
	v, ok := paramOf(ps, k)
	return v.s, ok && v.k == kString
}

// canonicalSig devolve a assinatura na forma low-S (s ≤ n/2) para a ECDSA; Ed25519 já recusa a forma não canônica.
func canonicalSig(alg Alg, sig []byte) []byte {
	if alg != ECDSAP256 || len(sig) != 64 {
		return sig
	}
	n := elliptic.P256().Params().N
	s := new(big.Int).SetBytes(sig[32:])
	if s.Cmp(new(big.Int).Rsh(n, 1)) <= 0 {
		return sig
	}
	out := append([]byte(nil), sig[:32]...)
	return append(out, new(big.Int).Sub(n, s).FillBytes(make([]byte, 32))...)
}

func verify(k Key, base, sig []byte) bool {
	switch k.Alg {
	case Ed25519:
		pub, ok := k.Pub.(ed25519.PublicKey)
		return ok && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, base, sig)
	case ECDSAP256:
		pub, ok := k.Pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return false
		}
		h := sha256.Sum256(base)
		return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}
