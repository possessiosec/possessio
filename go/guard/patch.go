// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"encoding/hex"
	"strings"
	"time"
)

// PatchAction é o que o patch faz; todas só restringem (BK-G31).
type PatchAction int

const (
	DenyMatch PatchAction = iota
	Tighten
	BlockRoute
	StepUpRoute
)

// MaxPatchValidity é a validade máxima de um patch (BK-G30).
const MaxPatchValidity = 90 * 24 * time.Hour

var (
	patchKeys = map[string]bool{"id": true, "reference": true, "target": true, "action": true, "match": true, "tighten": true,
		"mode": true, "owner": true, "issued_at": true, "expires_at": true, "fix_link": true, "demotion": true, "evidence": true}
	tightenKeys = map[string]bool{"max_length": true, "min_length": true, "pattern": true, "format": true, "enum": true,
		"minimum": true, "maximum": true, "nullable": true, "max_items": true, "min_items": true}
	patchID = mustRegex("[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
)

// VirtualPatch é a regra assinada que só restringe uma rota de uma release (BK-G30, BK-G31). Imutável.
type VirtualPatch struct {
	ID, Reference, Application, Release, RouteKey string
	Field                                         string // "" quando a ação vale para a rota inteira
	Action                                        PatchAction
	matchPattern                                  *LinearRegex
	tighten                                       *Schema
	tightenMaxItems, tightenMinItems              *int
	Mode                                          Mode
	Retired                                       bool
	Owner                                         string
	IssuedAt, ExpiresAt                           time.Time
	RefusalMultiple                               float64
	evidence                                      *Request
	canonical                                     []byte
}

// Evidence é a requisição que reproduz o achado; tem de ser recusada (BK-G32).
func (p *VirtualPatch) Evidence() *Request { return p.evidence }

// CanonicalBytes é a forma canônica do patch como foi compilado.
func (p *VirtualPatch) CanonicalBytes() []byte { return append([]byte(nil), p.canonical...) }

// WithMode devolve uma cópia em outro modo (ciclo de vida, CI).
func (p *VirtualPatch) WithMode(m Mode, retired bool) *VirtualPatch {
	c := *p
	c.Mode, c.Retired = m, retired
	return &c
}

// CompilePatch compila e checa que o patch só restringe o contrato da release alvo.
func CompilePatch(js []byte, contracts *ContractSet) (*VirtualPatch, error) {
	root, err := ParseJSON(js)
	if err != nil {
		return nil, &CompileError{"patch is not strict JSON: " + err.(*Ambiguous).Type}
	}
	return compilePatchTree(root, contracts)
}

func compilePatchTree(root any, contracts *ContractSet) (*VirtualPatch, error) {
	m, ok := root.(*Object)
	if !ok {
		return nil, &CompileError{"patch must be an object"}
	}
	var errs []string
	add := func(s string) { errs = append(errs, s) }
	for _, k := range m.Keys {
		if !patchKeys[k] {
			add("unknown key " + k)
		}
	}
	p := &VirtualPatch{RefusalMultiple: 3.0, Mode: Enforce}
	p.ID = requiredText(m, "id", &errs)
	if p.ID != "" && !patchID.Matches(p.ID) {
		add("bad id")
	}
	p.Reference = requiredText(m, "reference", &errs)
	p.Owner = requiredText(m, "owner", &errs)
	action := -1
	switch a := javaString(m.Get("action")); a {
	case "deny_match":
		action = int(DenyMatch)
	case "tighten":
		action = int(Tighten)
	case "block_route":
		action = int(BlockRoute)
	case "step_up":
		action = int(StepUpRoute)
	case "budget":
		add("budget patches arrive with flow and budgets (M11)")
	default:
		add("patches can only restrict: action " + a + " does not exist")
	}
	p.Action = PatchAction(action)
	mv := any("enforce")
	if m.Has("mode") {
		mv = m.Get("mode")
	}
	if md, ok := parseMode(mv); !ok {
		add("bad mode")
	} else {
		p.Mode = md
		if md == Off {
			add("a patch is monitor or enforce")
		}
	}
	issued, okI := instant(m, "issued_at", &errs)
	expires, okE := instant(m, "expires_at", &errs)
	if okI && okE {
		if !expires.After(issued) {
			add("expires_at must be after issued_at")
		}
		if expires.Sub(issued) > MaxPatchValidity {
			add("expiry above 90 days (BK-G30)")
		}
	}
	p.IssuedAt, p.ExpiresAt = issued, expires
	if dm, ok := m.Get("demotion").(*Object); ok {
		switch rm := dm.Get("refusal_multiple").(type) {
		case int64:
			p.RefusalMultiple = float64(rm)
		case *Decimal:
			f, _ := rm.rat().Float64()
			p.RefusalMultiple = f
		}
		if p.RefusalMultiple <= 1.0 {
			add("refusal_multiple must be above 1")
		}
	}
	hasField := false
	if tm, ok := m.Get("target").(*Object); !ok {
		add("target must be an object")
	} else {
		p.Application = javaString(tm.Get("application"))
		p.Release = javaString(tm.Get("release"))
		p.RouteKey = javaString(tm.Get("route"))
		if f := tm.Get("field"); f != nil {
			p.Field, hasField = javaString(f), true
		}
		for _, k := range tm.Keys {
			if k != "application" && k != "release" && k != "route" && k != "field" {
				add("target: unknown key " + k)
			}
		}
	}
	if p.Application != contracts.Application || p.Release != contracts.Release {
		add("target release is not the contract's release")
	}
	rc := contracts.Route(p.RouteKey)
	if rc == nil {
		add("target route is not declared")
	}
	var base *Schema
	if rc != nil && hasField {
		if base = resolveField(rc, p.Field); base == nil {
			add("target field is not declared in the contract")
		}
	}
	needsField := action == int(DenyMatch) || action == int(Tighten)
	if needsField && !hasField {
		add("action needs a target field")
	}
	if !needsField && hasField && action >= 0 {
		add("route-wide action takes no field")
	}
	if action == int(DenyMatch) {
		mm, ok := m.Get("match").(*Object)
		pat, okP := "", false
		if ok {
			pat, okP = mm.Get("pattern").(string)
		}
		if ok && okP && mm.Len() == 1 {
			re, err := CompileRegex(pat)
			if err != nil {
				add("match " + err.Error())
			} else {
				p.matchPattern = re
				if int64(re.States())*DefaultMaxBody > DefaultPatternCost*100 {
					add("match pattern cost above budget")
				}
			}
		} else {
			add("deny_match needs match.pattern")
		}
	} else if m.Has("match") {
		add("match only applies to deny_match")
	}
	if action == int(Tighten) {
		tmap, ok := m.Get("tighten").(*Object)
		if !ok || tmap.Len() == 0 {
			add("tighten needs constraints")
		} else if base != nil {
			restrictOnly(base, tmap, &errs)
			if base.Kind == KindArray {
				p.tightenMaxItems = natKey(tmap, "max_items", "tighten", &errs)
				p.tightenMinItems = natKey(tmap, "min_items", "tighten", &errs)
			} else if len(errs) == 0 {
				s := tmap.clone()
				s.put("type", strings.ToLower(base.Kind.String()))
				p.tighten = compileSchema(s, "tighten", &errs, DefaultPatternCost, rc.MaxBodyBytes)
			}
		}
	} else if m.Has("tighten") {
		add("tighten only applies to action tighten")
	}
	p.evidence = evidenceOf(m.Get("evidence"), &errs)
	if len(errs) > 0 {
		return nil, compileErrs(errs)
	}
	p.canonical = Canonical(m)
	return p, nil
}

// restrictOnly: cada restrição tem de ser igual ou mais estreita que a do contrato (BK-G31).
func restrictOnly(base *Schema, t *Object, errs *[]string) {
	add := func(s string) { *errs = append(*errs, "patches can only restrict: "+s) }
	for _, k := range t.Keys {
		if !tightenKeys[k] {
			add(k + " cannot be tightened")
			continue
		}
		v := t.M[k]
		str, num, arr := base.Kind == KindString, base.Kind == KindInteger || base.Kind == KindNumber, base.Kind == KindArray
		applies := true
		switch k {
		case "max_length", "min_length", "pattern", "format", "enum":
			applies = str
		case "minimum", "maximum":
			applies = num
		case "max_items", "min_items":
			applies = arr
		}
		if !applies {
			add(k + " does not apply to " + base.Kind.String())
			continue
		}
		l, isLong := v.(int64)
		switch k {
		case "max_length":
			if !isLong || (base.MaxLength != nil && l > int64(*base.MaxLength)) {
				add("max_length wider than the contract")
			}
		case "min_length":
			if !isLong || (base.MinLength != nil && l < int64(*base.MinLength)) {
				add("min_length wider than the contract")
			}
		case "max_items":
			if !isLong || (base.MaxItems != nil && l > int64(*base.MaxItems)) {
				add("max_items wider than the contract")
			}
		case "min_items":
			if !isLong || (base.MinItems != nil && l < int64(*base.MinItems)) {
				add("min_items wider than the contract")
			}
		case "nullable":
			if v != false {
				add("nullable can only become false")
			}
		case "maximum":
			if d := toDecimal(v); d == nil || (base.Maximum != nil && d.Cmp(base.Maximum) > 0) {
				add("maximum wider than the contract")
			}
		case "minimum":
			if d := toDecimal(v); d == nil || (base.Minimum != nil && d.Cmp(base.Minimum) < 0) {
				add("minimum wider than the contract")
			}
		case "enum":
			lst, ok := v.([]any)
			bad := !ok
			if ok && base.Enum != nil {
				for _, e := range lst {
					if s, isS := e.(string); !isS || !contains(base.Enum, s) {
						bad = true
					}
				}
			}
			if bad {
				add("enum has values outside the contract")
			}
		}
	}
}

func unescapePointer(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
}

// resolveField resolve /a/b, /tags/*, query:nome, path:nome.
func resolveField(rc *RouteContract, field string) *Schema {
	if strings.HasPrefix(field, "query:") {
		return rc.Query[field[6:]]
	}
	if strings.HasPrefix(field, "path:") {
		return rc.PathParams[field[5:]]
	}
	if !strings.HasPrefix(field, "/") || rc.Body == nil {
		return nil
	}
	s := rc.Body
	for _, part := range strings.Split(field[1:], "/") {
		switch {
		case s.Kind == KindObject:
			s = s.Props[unescapePointer(part)]
		case s.Kind == KindArray && part == "*":
			s = s.Items
		default:
			return nil
		}
		if s == nil {
			return nil
		}
	}
	return s
}

func evidenceOf(o any, errs *[]string) *Request {
	e, ok := o.(*Object)
	if !ok {
		*errs = append(*errs, "evidence is required (BK-G30)")
		return nil
	}
	method, ok1 := e.Get("method").(string)
	tgt, ok2 := e.Get("target").(string)
	if !ok1 || !ok2 {
		*errs = append(*errs, "evidence needs method and target")
		return nil
	}
	r := NewRequest(method, tgt)
	if hs, ok := e.Get("headers").([]any); ok {
		for _, h := range hs {
			kv, ok := h.([]any)
			if ok && len(kv) == 2 {
				k, okK := kv[0].(string)
				v, okV := kv[1].(string)
				if okK && okV {
					r.Header(k, v)
					continue
				}
			}
			*errs = append(*errs, "evidence header must be [name, value]")
		}
	}
	if s, ok := e.Get("body").(string); ok {
		r.BodyString(s)
	}
	if s, ok := e.Get("body_hex").(string); ok {
		b, err := hex.DecodeString(s)
		if err != nil {
			*errs = append(*errs, "evidence body_hex must be hex")
		} else {
			r.Body(b)
		}
	}
	return r
}

func requiredText(m *Object, k string, errs *[]string) string {
	if s, ok := m.Get(k).(string); ok && strings.TrimSpace(s) != "" {
		return s
	}
	*errs = append(*errs, k+" is required")
	return ""
}

func instant(m *Object, k string, errs *[]string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, javaString(m.Get(k)))
	if err != nil {
		*errs = append(*errs, k+" must be an RFC 3339 UTC instant")
		return time.Time{}, false
	}
	return t, true
}

// ---- avaliação ----

func (p *VirtualPatch) appliesTo(c *ContractSet, r *RouteContract) bool {
	return !p.Retired && p.Application == c.Application && p.Release == c.Release && p.RouteKey == r.Key()
}

// readsBody: o patch olha um campo do corpo (não query: nem path:, nem a rota inteira).
func (p *VirtualPatch) readsBody() bool {
	return p.Action != BlockRoute && p.Action != StepUpRoute && strings.HasPrefix(p.Field, "/")
}

// hits diz se a requisição cai no patch. Valores são lidos aqui e nunca saem.
func (p *VirtualPatch) hits(jsonBody any, hasJSON bool, form []pair, hasForm bool, query []pair, pathParams map[string]string) bool {
	if p.Action == BlockRoute || p.Action == StepUpRoute {
		return true
	}
	var values []any
	switch {
	case strings.HasPrefix(p.Field, "query:"):
		n := p.Field[6:]
		for _, q := range query {
			if q.k == n {
				values = append(values, q.v)
			}
		}
	case strings.HasPrefix(p.Field, "path:"):
		if v, ok := pathParams[p.Field[5:]]; ok {
			values = append(values, v)
		}
	case hasForm:
		n := p.Field[1:]
		for _, f := range form {
			if f.k == n {
				values = append(values, f.v)
			}
		}
	case hasJSON && jsonBody != nil:
		collect(jsonBody, strings.Split(p.Field[1:], "/"), 0, &values)
	}
	txt := !hasJSON || jsonBody == nil || strings.HasPrefix(p.Field, "query:") || strings.HasPrefix(p.Field, "path:")
	for _, v := range values {
		if p.hit(v, txt) {
			return true
		}
	}
	return false
}

func collect(node any, parts []string, k int, out *[]any) {
	if k == len(parts) {
		*out = append(*out, node)
		return
	}
	switch n := node.(type) {
	case *Object:
		key := unescapePointer(parts[k])
		if n.Has(key) {
			collect(n.M[key], parts, k+1, out)
		}
	case []any:
		if parts[k] == "*" {
			for _, o := range n {
				collect(o, parts, k+1, out)
			}
		}
	}
}

func (p *VirtualPatch) hit(v any, txt bool) bool {
	if p.Action == DenyMatch {
		if v == nil {
			return false
		}
		s := javaString(v)
		if d, ok := v.(*Decimal); ok {
			s = d.PlainString()
		}
		return p.matchPattern.Matches(s)
	}
	if p.tighten == nil {
		l, ok := v.([]any)
		if !ok {
			return false
		}
		return (p.tightenMaxItems != nil && len(l) > *p.tightenMaxItems) || (p.tightenMinItems != nil && len(l) < *p.tightenMinItems)
	}
	if s, ok := v.(string); ok && txt {
		return p.tighten.validateText(s, "") != nil
	}
	return p.tighten.validate(v, "") != nil
}

func (p *VirtualPatch) violation() *Violation {
	switch p.Action {
	case BlockRoute:
		return &Violation{"virtual_patch", 403, p.ID, ""}
	case StepUpRoute:
		return &Violation{"step_up_required", 401, p.ID, ""}
	}
	return &Violation{"virtual_patch", 400, p.ID, p.Field}
}

// PatchCheck é o portão de CI antes da assinatura (BK-G32): o patch, forçado a enforce, tem de recusar a própria
// evidência e não pode recusar nenhuma requisição do corpus que o contrato sozinho aceita.
func PatchCheck(p *VirtualPatch, base *Policy, corpus []*Request) (bool, []string) {
	g := New(nopTelemetry{})
	with := &Policy{Contracts: base.Contracts, Patches: append(append([]*VirtualPatch(nil), base.Patches...), p.WithMode(Enforce, false)), Options: base.Options}
	var reasons []string
	if g.Evaluate(with, p.evidence).Forwards() {
		reasons = append(reasons, "evidence is not refused by the patch")
	}
	for k, r := range corpus {
		if g.Evaluate(base, r).Forwards() && !g.Evaluate(with, r).Forwards() {
			reasons = append(reasons, "regression: corpus request "+itoa(k)+" is refused with the patch")
		}
	}
	return len(reasons) == 0, reasons
}

type nopTelemetry struct{}

func (nopTelemetry) Event(Event)                   {}
func (nopTelemetry) Latency(string, time.Duration) {}

func itoa(i int) string { return javaString(int64(i)) }
