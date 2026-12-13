// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package cpsync é o sync do plano de controle do gate (spec/suite/control-plane-sync.md, BK-R10..R17): o gate
// puxa por HTTPS com mTLS um bundle JWS ES256 assinado, verifica contra a raiz que o operador fixou e um piso local
// que o bundle não muda, guarda o último bundle válido com escrita atômica e aplica a política no gate em execução.
// Verify é pura; Runner faz o ciclo; HTTPFetcher puxa; Store guarda; ChangeLog registra (BK-R15); Telemetry conta
// (BK-R16); CRLExtension recusa certificado revogado.
package cpsync

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"math/big"
	"strings"
	"time"
	"unicode/utf8"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// MaxBundleBytes é o tamanho máximo do envelope.
const MaxBundleBytes = 1 << 20

// Tipos de decisão.
const (
	KindApply     = "apply"
	KindUnchanged = "unchanged"
	KindRefuse    = "refuse"
)

// Signer é uma assinatura conferida.
type Signer struct {
	Role      string // control ou local
	Kid       string // thumbprint RFC 7638
	Delegated bool   // control por delegação da raiz
}

// Decision é o resultado de Verify. Bundle só vem em apply e unchanged.
type Decision struct {
	Kind, Reason string
	Loosening    bool
	Loosened     []string
	Bundle       *Bundle
	UnderAttack  bool // o estado e o bundle estão em paranoia: toda mudança vai ao SIEM como alerta
}

func refuse(reason string) Decision { return Decision{Kind: KindRefuse, Reason: reason} }

// Bundle é um bundle verificado.
type Bundle struct {
	Raw                []byte
	Payload            string // JSON canônico
	Digest             string // base64url(SHA-256(payload))
	Org                string
	Version            int64
	Issued, NextUpdate time.Time
	Deadline           time.Time // min(nextUpdate, issued + teto local)
	Policy             Policy
	Trust              Trust
	Delta              *RegistryDelta
	Signers            []Signer
	routes             []any
}

// RoutesJSON são as rotas como vieram, para gate.ApplyPolicy.
func (b *Bundle) RoutesJSON() []any { return b.routes }

// JWKSText é o JWKS do IdP do bundle, ou "" se o bundle não traz.
func (b *Bundle) JWKSText() string {
	if !b.Trust.HasJWKS {
		return ""
	}
	keys := make([]any, len(b.Trust.JWKS))
	for i, k := range b.Trust.JWKS {
		keys[i] = k
	}
	s, _ := Canonical(map[string]any{"keys": keys})
	return s
}

// State é o estado contra o qual o próximo bundle é conferido.
func (b *Bundle) State() *State {
	return &State{Version: b.Version, Digest: b.Digest, Policy: b.Policy, Trust: b.Trust}
}

// State é o último bundle aplicado; antes do primeiro, a configuração local como versão 0.
type State struct {
	Version int64
	Digest  string
	Policy  Policy
	Trust   Trust
}

// reload: o bundle gravado, que já estava valendo antes do reinício, passa pela mesma regra de hoje; vencido ainda
// vale (a política nasce vencida). salvage: só para tirar de um bundle gravado recusado o que aperta (revogações e
// postura paranoia); exige a assinatura de controle e a organização, ignora a assinatura local que o piso não
// conhece mais e para antes de versão e piso. O resultado nunca vira política aplicada.
type options struct{ allowExpired, reload, salvage bool }

// Verify confere raw contra o estado, o piso e o relógio, na ordem do control-plane-sync §5.
func Verify(raw []byte, st *State, fl *Floor, now time.Time) Decision {
	return verify(raw, st, fl, now, options{})
}

type sigEntry struct {
	protected, signature string
	key                  *ecdsa.PublicKey
	kid, role, dlg       string
	sig                  []byte
}

func verify(raw []byte, st *State, fl *Floor, now time.Time, o options) Decision {
	b, local, refused := envelope(raw, fl, now, o)
	if refused != nil {
		return *refused
	}
	if o.salvage {
		return Decision{Kind: KindApply, Bundle: b}
	}
	return decide(st, b, local)
}

// envelope são as etapas 1 a 6 (envelope, payload canônico, assinaturas, esquema, organização e tempo): cada uma só
// passa ou recusa. Devolve o bundle e se a segunda assinatura local conferiu, ou a recusa. No modelo formal
// (Suite/Sync.lean) o resultado vira wellFormed, controlOk e localOk.
func envelope(raw []byte, fl *Floor, now time.Time, o options) (*Bundle, bool, *Decision) {
	refuse := func(reason string) (*Bundle, bool, *Decision) { d := refuse(reason); return nil, false, &d }
	// 1. envelope e cabeçalhos
	if len(raw) > MaxBundleBytes || !utf8.Valid(raw) {
		return refuse("bundle.MALFORMED")
	}
	env, err := jsonstrict.ParseObject(string(raw))
	if err != nil || len(env) != 2 {
		return refuse("bundle.MALFORMED")
	}
	payloadB64, ok1 := env["payload"].(string)
	sigs, ok2 := env["signatures"].([]any)
	if !ok1 || !ok2 || len(sigs) < 1 || len(sigs) > 4 {
		return refuse("bundle.MALFORMED")
	}
	entries := make([]*sigEntry, 0, len(sigs))
	kids := map[string]bool{}
	for _, s := range sigs {
		e, ok := parseSignature(s)
		if !ok || kids[e.kid] {
			return refuse("bundle.MALFORMED")
		}
		kids[e.kid] = true
		entries = append(entries, e)
	}
	// 2. payload canônico
	pb, err := b64Strict(payloadB64)
	if err != nil || !utf8.Valid(pb) {
		return refuse("bundle.MALFORMED")
	}
	top, err := jsonstrict.ParseObject(string(pb))
	if err != nil {
		return refuse("bundle.MALFORMED")
	}
	can, err := Canonical(top)
	if err != nil {
		return refuse("bundle.MALFORMED")
	}
	if can != string(pb) {
		return refuse("bundle.NOT_CANONICAL")
	}
	// 3. assinaturas
	var signers []Signer
	control, local := false, false
	for _, e := range entries {
		input := e.protected + "." + payloadB64
		switch e.role {
		case "control":
			delegated := false
			if e.dlg == "" {
				if fl.roots[e.kid] == nil {
					return refuse("bundle.UNTRUSTED")
				}
			} else {
				if !fl.delegationOK(e.dlg, e.kid, now) {
					return refuse("bundle.UNTRUSTED")
				}
				delegated = true
			}
			if !es256Verify(e.key, input, e.sig) {
				return refuse("bundle.SIGNATURE")
			}
			control = true
			signers = append(signers, Signer{Role: "control", Kid: e.kid, Delegated: delegated})
		case "local":
			if fl.second[e.kid] == nil {
				if o.salvage {
					continue
				}
				return refuse("bundle.UNTRUSTED")
			}
			if !es256Verify(e.key, input, e.sig) {
				return refuse("bundle.SIGNATURE")
			}
			local = true
			signers = append(signers, Signer{Role: "local", Kid: e.kid})
		}
	}
	if !control {
		return refuse("bundle.UNTRUSTED")
	}
	// 4. esquema
	if unknownMembers(top) {
		return refuse("bundle.UNKNOWN_FIELD")
	}
	b, err := parsePayload(top)
	if err != nil {
		return refuse("bundle.MALFORMED")
	}
	b.Raw, b.Payload, b.Signers = raw, can, signers
	sum := sha256.Sum256(pb)
	b.Digest = b64u.EncodeToString(sum[:])
	// 5. organização da identidade mTLS (BK-R10)
	if b.Org != fl.Org {
		return refuse("bundle.ORG_MISMATCH")
	}
	if o.salvage {
		return b, local, nil
	}
	// 6. tempo (BK-R12, BK-R13)
	if b.Issued.After(now.Add(fl.Skew)) {
		return refuse("bundle.NOT_YET_VALID")
	}
	b.Deadline = b.NextUpdate
	if capped := b.Issued.Add(fl.MaxGrace); capped.Before(b.Deadline) {
		b.Deadline = capped
	}
	if !now.Before(b.Deadline) && !o.allowExpired {
		return refuse("bundle.EXPIRED")
	}
	return b, local, nil
}

// decide são as etapas 7 e 8 (versão e piso), na ordem de Suite.Sync.decide.
func decide(st *State, b *Bundle, local bool) Decision {
	// 7. versão (BK-R12)
	switch {
	case b.Version < st.Version:
		return refuse("bundle.ROLLBACK")
	case b.Version == st.Version && b.Digest == st.Digest:
		return Decision{Kind: KindUnchanged, Bundle: b}
	case b.Version == st.Version:
		return refuse("bundle.VERSION_CONFLICT")
	}
	// 8. piso (BK-R14)
	if !b.Policy.AntiDowngrade {
		return refuse("floor.ANTI_DOWNGRADE")
	}
	loosened, indeterminate := classifyPolicyChange(st, b)
	// Afrouxar, ou mudar o que não se prova que aperta, pede a segunda assinatura em qualquer postura: em
	// paranoia o administrador sozinho aperta tudo, mas não afrouxa (decisão do mantenedor em 2026-12-07).
	underAttack := st.Policy.Posture.Paranoia() && b.Policy.Posture.Paranoia()
	if !local && requiresLocalApproval(len(loosened) > 0, indeterminate) {
		return Decision{Kind: KindRefuse, Reason: "floor.SECOND_SIGNATURE", Loosening: true, Loosened: loosened}
	}
	return Decision{Kind: KindApply, Bundle: b, Loosening: len(loosened) > 0, Loosened: loosened, UnderAttack: underAttack}
}

func requiresLocalApproval(loosened, indeterminate bool) bool {
	return loosened || indeterminate
}

var headerMembers = set("alg", "typ", "role", "kid", "jwk", "dlg")

func parseSignature(v any) (*sigEntry, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 2 {
		return nil, false
	}
	e := &sigEntry{}
	e.protected, ok = m["protected"].(string)
	if !ok {
		return nil, false
	}
	e.signature, ok = m["signature"].(string)
	if !ok {
		return nil, false
	}
	sig, err := b64Strict(e.signature)
	if err != nil || len(sig) != 64 {
		return nil, false
	}
	e.sig = sig
	hb, err := b64Strict(e.protected)
	if err != nil || !utf8.Valid(hb) {
		return nil, false
	}
	h, err := jsonstrict.ParseObject(string(hb))
	if err != nil || extra(h, headerMembers) {
		return nil, false
	}
	if h["alg"] != "ES256" || h["typ"] != "possessio-cp+jws" {
		return nil, false
	}
	e.role, _ = h["role"].(string)
	if e.role != "control" && e.role != "local" {
		return nil, false
	}
	jwk, ok := h["jwk"].(map[string]any)
	if !ok || len(jwk) != 4 || extra(jwk, set("kty", "crv", "x", "y")) {
		return nil, false
	}
	if e.key, err = server.P256PublicKey(jwk); err != nil {
		return nil, false
	}
	tp, _ := server.Thumbprint(jwk)
	if e.kid, ok = h["kid"].(string); !ok || e.kid != tp {
		return nil, false
	}
	if d, has := h["dlg"]; has {
		s, ok := d.(string)
		if !ok || s == "" || e.role != "control" || len(s) > 8192 {
			return nil, false
		}
		e.dlg = s
	}
	return e, true
}

func es256Verify(k *ecdsa.PublicKey, input string, sig []byte) bool {
	h := sha256.Sum256([]byte(input))
	return ecdsa.Verify(k, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// delegationOK confere a delegação da raiz fixada para a chave kid (control-plane-sync §4.3).
func (fl *Floor) delegationOK(token, kid string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	hb, err1 := b64Strict(parts[0])
	pb, err2 := b64Strict(parts[1])
	sig, err3 := b64Strict(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != 64 || !utf8.Valid(hb) || !utf8.Valid(pb) {
		return false
	}
	h, err := jsonstrict.ParseObject(string(hb))
	if err != nil || len(h) != 3 || h["alg"] != "ES256" || h["typ"] != "possessio-cp-dlg+jwt" {
		return false
	}
	rootKid, _ := h["kid"].(string)
	root := fl.roots[rootKid]
	if root == nil || !es256Verify(root, parts[0]+"."+parts[1], sig) {
		return false
	}
	p, err := jsonstrict.ParseObject(string(pb))
	if err != nil || len(p) != 4 || extra(p, set("exp", "jwk", "nbf", "org")) {
		return false
	}
	if c, err := Canonical(p); err != nil || c != string(pb) {
		return false
	}
	nbf, ok1 := p["nbf"].(int64)
	exp, ok2 := p["exp"].(int64)
	org, ok3 := p["org"].(string)
	jwk, ok4 := p["jwk"].(map[string]any)
	if !ok1 || !ok2 || !ok3 || !ok4 || org != fl.Org || now.Unix() < nbf || now.Unix() >= exp {
		return false
	}
	if len(jwk) != 4 || extra(jwk, set("kty", "crv", "x", "y")) {
		return false
	}
	if _, err := server.P256PublicKey(jwk); err != nil {
		return false
	}
	tp, err := server.Thumbprint(jwk)
	return err == nil && tp == kid
}

func parsePayload(top map[string]any) (*Bundle, error) {
	b := &Bundle{}
	if v, ok := top["v"].(int64); !ok || v != 1 {
		return nil, errMalformed
	}
	var ok bool
	if b.Org, ok = str(top, "org", orgRe, true); !ok {
		return nil, errMalformed
	}
	if b.Version, ok = integer(top, "version", 1); !ok {
		return nil, errMalformed
	}
	issued, ok1 := integer(top, "issued", 0)
	next, ok2 := integer(top, "nextUpdate", 0)
	if !ok1 || !ok2 || issued >= next {
		return nil, errMalformed
	}
	b.Issued, b.NextUpdate = time.Unix(issued, 0), time.Unix(next, 0)
	pol, err := parsePolicy(top["policy"])
	if err != nil {
		return nil, err
	}
	b.Policy = pol
	if pol.Posture.Paranoia() && (!pol.Posture.ReviewBy.After(b.Issued) || pol.Posture.ReviewBy.After(b.Issued.Add(MaxRelax))) {
		return nil, errMalformed // revisão depois da emissão e em até 30 dias (BK-O15)
	}
	b.routes = top["policy"].(map[string]any)["routes"].([]any)
	if b.Trust, b.Delta, err = parseTrust(top); err != nil {
		return nil, err
	}
	return b, nil
}

// StateFromJSON lê um estado {"version","digest","policy", e opcionais "crl","deviceCa","jwks"}: o dos casos de
// contrato e o que a CLI passa a `sync verify`.
func StateFromJSON(m map[string]any) (*State, error) {
	if extra(m, set("version", "digest", "policy", "crl", "deviceCa", "jwks")) {
		return nil, errUnknown
	}
	st := &State{}
	var ok bool
	if st.Version, ok = integer(m, "version", 0); !ok {
		return nil, errMalformed
	}
	if st.Digest, ok = str(m, "digest", nil, true); !ok {
		return nil, errMalformed
	}
	p, err := parsePolicy(m["policy"])
	if err != nil {
		return nil, err
	}
	st.Policy = p
	if st.Trust, _, err = parseTrust(m); err != nil {
		return nil, err
	}
	return st, nil
}

// BaselineFromGateConfig é o estado versão 0 tirado de possessio-gate.json: as rotas e, se embutido, o JWKS.
func BaselineFromGateConfig(text string) (*State, error) {
	root, err := jsonstrict.ParseObject(text)
	if err != nil {
		return nil, errMalformed
	}
	routes, _ := root["routes"].([]any)
	if routes == nil {
		routes = []any{}
	}
	m := map[string]any{"version": int64(0), "digest": "", "policy": map[string]any{"antiDowngrade": true, "routes": routes}}
	if tok, ok := root["token"].(map[string]any); ok {
		if j, ok := tok["jwks"].(map[string]any); ok {
			if ks, ok := j["keys"].([]any); ok && len(ks) > 0 {
				m["jwks"] = map[string]any{"keys": ks}
			}
		}
	}
	return StateFromJSON(m)
}
