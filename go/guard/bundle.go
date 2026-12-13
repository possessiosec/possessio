// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
)

// BundleFormat é a carga do pacote do guard (BK-R12, BK-G81).
const BundleFormat = "possessio-guard-bundle/1"

// BundleKind diz quem pode assinar: human (pessoas; duas para alargar), auto_promotion (plano de controle, só
// aperta, BK-G65) e auto_demotion (plano de controle, só volta a versão conhecida ou baixa modos, BK-G33, BK-G66).
type BundleKind string

const (
	KindHuman         BundleKind = "human"
	KindAutoPromotion BundleKind = "auto_promotion"
	KindAutoDemotion  BundleKind = "auto_demotion"
)

// Sig é uma assinatura ES256 (P1363, 64 bytes em base64url) de um papel.
type Sig struct{ Kid, Role, Value string }

// SignedEnvelope é a carga canônica com assinaturas de um ou mais papéis: human, control_plane ou pipeline. A
// carga é assinada como está; o verificador nunca reserializa.
type SignedEnvelope struct {
	payload    []byte
	Signatures []Sig
}

// Unsigned cria o envelope sem assinatura.
func Unsigned(payload []byte) *SignedEnvelope {
	return &SignedEnvelope{payload: append([]byte(nil), payload...)}
}

// Payload devolve uma cópia da carga.
func (e *SignedEnvelope) Payload() []byte { return append([]byte(nil), e.payload...) }

// Sign devolve uma cópia com mais uma assinatura.
func (e *SignedEnvelope) Sign(kid, role string, key *ecdsa.PrivateKey) (*SignedEnvelope, error) {
	h := sha256.Sum256(e.payload)
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	out := &SignedEnvelope{payload: e.payload, Signatures: append(append([]Sig(nil), e.Signatures...),
		Sig{kid, role, base64.RawURLEncoding.EncodeToString(sig)})}
	return out, nil
}

// ValidSigners são os kids distintos com assinatura válida no papel, contra as chaves confiáveis desse papel.
func (e *SignedEnvelope) ValidSigners(role string, trusted map[string]*ecdsa.PublicKey) []string {
	var out []string
	h := sha256.Sum256(e.payload)
	for _, g := range e.Signatures {
		if g.Role != role || contains(out, g.Kid) {
			continue
		}
		k := trusted[g.Kid]
		if k == nil {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(g.Value, "="))
		if err != nil || len(raw) != 64 {
			continue
		}
		if ecdsa.Verify(k, h[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
			out = append(out, g.Kid)
		}
	}
	return out
}

// BuildBundle monta a carga canônica, ainda sem assinatura.
func BuildBundle(sequence int64, kind BundleKind, c *ContractSet, patches []*VirtualPatch) *SignedEnvelope {
	m := newObject()
	m.put("format", BundleFormat)
	m.put("sequence", sequence)
	m.put("kind", string(kind))
	cv, _ := ParseJSON(c.canonical)
	m.put("contracts", cv)
	ps := []any{}
	for _, p := range patches {
		if p.Retired {
			continue
		}
		t, _ := ParseJSON(p.canonical)
		o := t.(*Object)
		o.put("mode", p.Mode.String())
		ps = append(ps, o)
	}
	m.put("patches", ps)
	return Unsigned(Canonical(m))
}

func withoutMode(p *VirtualPatch) []byte {
	t, _ := ParseJSON(p.canonical)
	o := t.(*Object)
	o.remove("mode")
	return Canonical(o)
}

func withoutModes(c *ContractSet) []byte {
	t, _ := ParseJSON(c.canonical)
	o := t.(*Object)
	o.remove("mode")
	for _, r := range o.Get("routes").([]any) {
		r.(*Object).remove("mode")
	}
	return Canonical(o)
}

// ErrBundleRefused marca a recusa do pacote; a mensagem diz o motivo.
var ErrBundleRefused = errors.New("pacote recusado")

func refused(f string, a ...any) error {
	return fmt.Errorf("%w: "+f, append([]any{ErrBundleRefused}, a...)...)
}

type bundleState struct {
	policy   *Policy
	sequence int64
	history  map[string]bool
}

// Verifier verifica pacotes e guarda o último válido por aplicação e release (BK-R, BK-G81): sequência sempre
// crescente; human com ao menos uma pessoa e duas distintas para alargar (BK-R14); auto_promotion com a chave do
// plano de controle, só aperta e sem patch novo (BK-G62, BK-G65); auto_demotion com a chave do plano de controle,
// só volta a versão aceita ou baixa modos (BK-G33, BK-G66). A chave do plano nunca assina um pacote human.
type Verifier struct {
	humans, controlPlane map[string]*ecdsa.PublicKey
	mu                   sync.Mutex
	state                map[string]*bundleState
	last                 *Policy
}

// NewVerifier cria o verificador com as chaves confiáveis de cada papel.
func NewVerifier(humans, controlPlane map[string]*ecdsa.PublicKey) *Verifier {
	return &Verifier{humans: humans, controlPlane: controlPlane, state: map[string]*bundleState{}}
}

// Current é a política aceita da release, ou nil.
func (v *Verifier) Current(application, release string) *Policy {
	v.mu.Lock()
	defer v.mu.Unlock()
	if s := v.state[application+"@"+release]; s != nil {
		return s.policy
	}
	return nil
}

// Last é a última política aceita, de qualquer release.
func (v *Verifier) Last() *Policy { v.mu.Lock(); defer v.mu.Unlock(); return v.last }

// Accept verifica; o estado não muda na recusa.
func (v *Verifier) Accept(env *SignedEnvelope) (*Policy, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	root, err := ParseJSON(env.payload)
	if err != nil {
		return nil, refused("bundle is not strict JSON")
	}
	m, ok := root.(*Object)
	if !ok {
		return nil, refused("bundle must be an object")
	}
	if m.Get("format") != BundleFormat {
		return nil, refused("format must be %s", BundleFormat)
	}
	seq, ok := m.Get("sequence").(int64)
	if !ok || seq <= 0 {
		return nil, refused("bad sequence")
	}
	kind := BundleKind(strings.ToLower(javaString(m.Get("kind"))))
	if kind != KindHuman && kind != KindAutoPromotion && kind != KindAutoDemotion {
		return nil, refused("bad kind")
	}
	contracts, err := compileTree(m.Get("contracts"))
	if err != nil {
		return nil, refused("bundle does not compile: %s", err)
	}
	pl, ok := m.Get("patches").([]any)
	if !ok {
		return nil, refused("patches must be a list")
	}
	var patches []*VirtualPatch
	for _, po := range pl {
		p, err := CompilePatch(Canonical(po), contracts)
		if err != nil {
			return nil, refused("bundle does not compile: %s", err)
		}
		patches = append(patches, p)
	}
	key := contracts.Application + "@" + contracts.Release
	cur := v.state[key]
	if cur != nil && seq <= cur.sequence {
		return nil, refused("sequence %d is not after %d", seq, cur.sequence)
	}
	people := env.ValidSigners("human", v.humans)
	plane := env.ValidSigners("control_plane", v.controlPlane)
	switch kind {
	case KindHuman:
		if len(people) == 0 {
			return nil, refused("human bundle without a valid human signature")
		}
		if cur != nil {
			widen := append(DiffReasons(cur.policy.Contracts, contracts), patchReasons(cur.policy.Patches, patches)...)
			if len(widen) > 0 && len(people) < 2 {
				return nil, refused("widening needs two distinct human signatures (BK-R14): %v", widen)
			}
		}
	case KindAutoPromotion:
		if len(plane) == 0 {
			return nil, refused("promotion without a valid control plane signature")
		}
		if cur == nil {
			return nil, refused("promotion needs a human-signed version first")
		}
		if w := DiffReasons(cur.policy.Contracts, contracts); len(w) > 0 {
			return nil, refused("automatic promotion may only tighten: %v", w)
		}
		if !samePatches(cur.policy.Patches, patches, false) {
			return nil, refused("automatic promotion cannot change patches")
		}
	case KindAutoDemotion:
		if len(plane) == 0 {
			return nil, refused("demotion without a valid control plane signature")
		}
		if cur == nil {
			return nil, refused("nothing to demote")
		}
		if !cur.history[contracts.digest] && !onlyModesLowered(cur.policy.Contracts, contracts) {
			return nil, refused("demotion must return to an accepted version or only lower modes")
		}
		if !samePatches(cur.policy.Patches, patches, true) {
			return nil, refused("demotion may only lower patch modes")
		}
	}
	history := map[string]bool{contracts.digest: true}
	if cur != nil {
		for h := range cur.history {
			history[h] = true
		}
	}
	policy := &Policy{Contracts: contracts, Patches: patches}
	v.state[key] = &bundleState{policy, seq, history}
	v.last = policy
	return policy, nil
}

func findPatch(l []*VirtualPatch, id string) *VirtualPatch {
	for _, p := range l {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func samePatches(old, neu []*VirtualPatch, modesMayDrop bool) bool {
	if len(old) != len(neu) {
		return false
	}
	for _, o := range old {
		n := findPatch(neu, o.ID)
		if n == nil || !sameExceptMode(o, n) {
			return false
		}
		if modesMayDrop {
			if rank(n.Mode) > rank(o.Mode) {
				return false
			}
		} else if n.Mode != o.Mode {
			return false
		}
	}
	return true
}

// ---- alargamento (ContractDiff) ----

// Widens diz se o novo conjunto aceita alguma requisição que o atual recusa. Na dúvida, conta como alargar.
func Widens(old, neu *ContractSet) bool { return len(DiffReasons(old, neu)) > 0 }

// DiffReasons são os motivos de alargamento, vazio quando o novo só aperta ou é igual.
func DiffReasons(old, neu *ContractSet) []string {
	var out []string
	if old == nil {
		return out
	}
	if old.Application != neu.Application {
		out = append(out, "application changed")
	}
	if old.Complete && !neu.Complete {
		out = append(out, "contract_set complete → partial")
	}
	if rank(neu.Mode) < rank(old.Mode) {
		out = append(out, "application mode lowered")
	}
	for _, n := range neu.Routes {
		o := old.Route(n.Key())
		if o == nil {
			if old.Complete {
				out = append(out, n.Key()+": new route in a complete set")
			}
			continue
		}
		diffRoute(o, n, &out)
	}
	for _, o := range old.Routes {
		if neu.Route(o.Key()) == nil && !old.Complete {
			out = append(out, o.Key()+": contract removed from a partial set")
		}
	}
	return out
}

func diffRoute(o, n *RouteContract, out *[]string) {
	k := n.Key()
	add := func(s string) { *out = append(*out, k+": "+s) }
	if rank(n.Mode) < rank(o.Mode) {
		add("mode lowered")
	}
	if n.MaxBodyBytes > o.MaxBodyBytes {
		add("max_body_bytes raised")
	}
	if n.MaxDepth > o.MaxDepth {
		add("max_depth raised")
	}
	if o.ContentType != n.ContentType {
		add("content_type changed")
	}
	if n.Opaque && !o.Opaque {
		add("body became opaque")
	}
	if o.Body != nil && n.Body != nil {
		diffSchema(o.Body, n.Body, k+" body", out)
	} else if o.Body != nil {
		add("body contract removed")
	}
	diffParams(o.PathParams, n.PathParams, n.paramOrder, k+" path", out)
	diffParams(o.Query, n.Query, sortedKeys(n.Query), k+" query", out)
}

func sortedKeys(m map[string]*Schema) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sortUTF16(ks)
	return ks
}

func diffParams(o, n map[string]*Schema, order []string, where string, out *[]string) {
	for _, k := range order {
		if os := o[k]; os == nil {
			*out = append(*out, where+": parameter added")
		} else {
			diffSchema(os, n[k], where+":"+k, out)
		}
	}
}

func lt(a, b *int) bool { return b == nil || *b > *a } // novo sem limite ou maior

func diffSchema(o, n *Schema, where string, out *[]string) {
	add := func(s string) { *out = append(*out, where+": "+s) }
	if o.Kind != n.Kind {
		add("type changed")
		return
	}
	if n.Nullable && !o.Nullable {
		add("became nullable")
	}
	if o.MaxLength != nil && lt(o.MaxLength, n.MaxLength) {
		add("max_length raised")
	}
	if o.MinLength != nil && (n.MinLength == nil || *n.MinLength < *o.MinLength) {
		add("min_length lowered")
	}
	if o.Pattern != nil && (n.Pattern == nil || n.Pattern.source != o.Pattern.source) {
		add("pattern changed")
	}
	if o.Format != "" && o.Format != n.Format {
		add("format changed")
	}
	if o.Enum != nil {
		widened := n.Enum == nil
		for _, e := range n.Enum {
			if !contains(o.Enum, e) {
				widened = true
			}
		}
		if widened {
			add("enum widened")
		}
	}
	if o.Minimum != nil && (n.Minimum == nil || n.Minimum.Cmp(o.Minimum) < 0) {
		add("minimum lowered")
	}
	if o.Maximum != nil && (n.Maximum == nil || n.Maximum.Cmp(o.Maximum) > 0) {
		add("maximum raised")
	}
	if o.MaxItems != nil && lt(o.MaxItems, n.MaxItems) {
		add("max_items raised")
	}
	if o.MinItems != nil && (n.MinItems == nil || *n.MinItems < *o.MinItems) {
		add("min_items lowered")
	}
	if o.MaxFields != nil && lt(o.MaxFields, n.MaxFields) {
		add("max_fields raised")
	}
	if o.Kind == KindArray {
		diffSchema(o.Items, n.Items, where+"/items", out)
	}
	if o.Kind == KindObject {
		if n.AdditionalAllowed && !o.AdditionalAllowed {
			add("additional fields allowed")
		}
		for _, r := range o.Required {
			if !n.requires(r) {
				add(r + " no longer required")
			}
		}
		for _, k := range n.PropOrder {
			if os := o.Props[k]; os == nil {
				if !o.AdditionalAllowed {
					add("field added")
				}
			} else {
				diffSchema(os, n.Props[k], where+"/"+k, out)
			}
		}
	}
}

// patchReasons: tirar, trocar ou rebaixar um patch alarga; acrescentar só restringe.
func patchReasons(old, neu []*VirtualPatch) []string {
	var out []string
	for _, o := range old {
		n := findPatch(neu, o.ID)
		if n == nil {
			out = append(out, "patch "+o.ID+" removed")
			continue
		}
		if !bytes.Equal(o.canonical, n.canonical) && !sameExceptMode(o, n) {
			out = append(out, "patch "+o.ID+" changed")
		}
		if rank(n.Mode) < rank(o.Mode) {
			out = append(out, "patch "+o.ID+" mode lowered")
		}
	}
	return out
}

func sameExceptMode(a, b *VirtualPatch) bool { return bytes.Equal(withoutMode(a), withoutMode(b)) }

// onlyModesLowered: mesmos contratos, só com modos iguais ou mais baixos (BK-G33, BK-G66).
func onlyModesLowered(old, neu *ContractSet) bool {
	if !bytes.Equal(withoutModes(old), withoutModes(neu)) {
		return false
	}
	if rank(neu.Mode) > rank(old.Mode) {
		return false
	}
	for _, n := range neu.Routes {
		if rank(n.Mode) > rank(old.Route(n.Key()).Mode) {
			return false
		}
	}
	return true
}
