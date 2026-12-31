// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"possessiosec.com/possessio/go/gate"
)

// Mode é o modo do guard por rota (BK-G12 reusa BK-X1..X6).
type Mode int

const (
	Off Mode = iota
	Monitor
	Enforce
)

func (m Mode) String() string { return [...]string{"off", "monitor", "enforce"}[m] }

func parseMode(v any) (Mode, bool) {
	switch v {
	case "off":
		return Off, true
	case "monitor":
		return Monitor, true
	case "enforce":
		return Enforce, true
	}
	return Enforce, false
}

func rank(m Mode) int { return int(m) }

// Constantes da forma intermediária possessio-guard/1 (BK-G10, BK-G11).
const (
	Format             = "possessio-guard/1"
	DefaultMaxBody     = 1024 * 1024
	DefaultMaxDepth    = 16
	DefaultPatternCost = int64(50_000_000)
	MaxTargetLength    = 8192
	ctJSON             = "application/json"
	ctForm             = "application/x-www-form-urlencoded"
)

var (
	methods   = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}
	appKeys   = map[string]bool{"format": true, "application": true, "release": true, "contract_set": true, "mode": true, "routes": true, "pattern_cost_budget": true}
	routeKeys = map[string]bool{"method": true, "path": true, "content_type": true, "body": true, "max_body_bytes": true, "max_depth": true,
		"path_params": true, "query": true, "mode": true, "latency_budget_ms": true, "response": true, "owner": true, "expires_at": true}
	segmentRe = mustRegex(`[A-Za-z0-9._~-]+|\{[a-z_][a-z0-9_]{0,31}\}`)
)

// RouteContract é o contrato de uma rota de uma release (BK-G10).
type RouteContract struct {
	Method, Path        string
	segments            []string
	keySegments         []string // o caminho pela chave de casamento do gate (gate.RouteKey, BK-G97)
	ContentType         string   // "" sem corpo declarado
	Opaque              bool
	Body                *Schema
	PathParams          map[string]*Schema
	paramOrder          []string
	Query               map[string]*Schema
	MaxBodyBytes        int
	MaxDepth            int
	Mode                Mode
	LatencyBudgetNanos  *int64
	ResponseContentType string
	ResponseMaxBytes    *int64
	ResponseHeaders     map[string]string
}

// Key é "POST /orders".
func (r *RouteContract) Key() string { return r.Method + " " + r.Path }

func (r *RouteContract) matchesPath(raw []string) bool { return segmentsMatch(r.segments, raw) }

func segmentsMatch(template, got []string) bool {
	if len(got) != len(template) {
		return false
	}
	for k, t := range template {
		if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
			if got[k] == "" {
				return false
			}
		} else if t != got[k] {
			return false
		}
	}
	return true
}

func (r *RouteContract) staticSegments() int {
	n := 0
	for _, s := range r.segments {
		if !strings.HasPrefix(s, "{") {
			n++
		}
	}
	return n
}

// ContractSet é o conjunto de contratos de uma aplicação numa release (BK-G10). complete recusa toda rota,
// método e tipo de conteúdo não declarados (BK-G12).
type ContractSet struct {
	Application, Release string
	Complete             bool
	Mode                 Mode
	Routes               []*RouteContract
	canonical            []byte
	digest               string
}

// CanonicalBytes é o que se assina no pacote de política (BK-R).
func (c *ContractSet) CanonicalBytes() []byte { return append([]byte(nil), c.canonical...) }

// Digest é o SHA-256 hex da forma canônica.
func (c *ContractSet) Digest() string { return c.digest }

// Route busca pela chave.
func (c *ContractSet) Route(key string) *RouteContract {
	for _, r := range c.Routes {
		if r.Key() == key {
			return r
		}
	}
	return nil
}

// match acha a rota do pedido. Vale a grafia exata do caminho e, como no gate (ST-115), a que só muda a caixa, a
// barra final ou a codificação percentual (BK-G97): a aplicação costuma ler as duas como a mesma rota. Ganha a rota
// mais específica; no empate, a de grafia exata; depois, a primeira na ordem canônica. known diz se algum caminho
// declarado casa, e exact se algum casa sem variação. O alvo do pedido nunca é reescrito.
func (c *ContractSet) match(method string, t *target) (best *RouteContract, known, exact bool) {
	key := strings.Split(gate.RouteKey("/" + strings.Join(t.segments, "/"))[1:], "/")
	bestExact := false
	for _, r := range c.Routes {
		same := r.matchesPath(t.raw)
		if !same && !segmentsMatch(r.keySegments, key) {
			continue
		}
		known, exact = true, exact || same
		if r.Method != method {
			continue
		}
		if best == nil || r.staticSegments() > best.staticSegments() ||
			r.staticSegments() == best.staticSegments() && same && !bestExact {
			best, bestExact = r, same
		}
	}
	return best, known, exact
}

func sha256Hex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// CompileContracts compila a forma intermediária. Qualquer chave desconhecida, modo, formato ou limite inválido
// recusa o contrato inteiro (falha fechada).
func CompileContracts(intermediate []byte) (*ContractSet, error) {
	root, err := ParseJSON(intermediate)
	if err != nil {
		return nil, &CompileError{"intermediate form is not strict JSON: " + err.(*Ambiguous).Type}
	}
	return compileTree(root)
}

func compileTree(root any) (*ContractSet, error) {
	app, ok := root.(*Object)
	if !ok {
		return nil, &CompileError{"intermediate form must be an object"}
	}
	var errs []string
	for _, k := range app.Keys {
		if !appKeys[k] {
			errs = append(errs, "unknown key "+k)
		}
	}
	if app.Get("format") != Format {
		errs = append(errs, "format must be "+Format)
	}
	application := nonEmpty(app.Get("application"), "application", &errs)
	release := nonEmpty(app.Get("release"), "release", &errs)
	cs := app.Get("contract_set")
	if cs != "complete" && cs != "partial" {
		errs = append(errs, "contract_set must be complete or partial")
	}
	appMode := modeOr(app, "mode", "enforce", "mode", &errs)
	cost := DefaultPatternCost
	if app.Has("pattern_cost_budget") {
		if l, ok := app.Get("pattern_cost_budget").(int64); ok && l > 0 {
			cost = l
		} else {
			errs = append(errs, "pattern_cost_budget must be positive")
		}
	}
	var routes []*RouteContract
	var normalized []*Object
	seen := map[string]bool{}
	if rs, ok := app.Get("routes").([]any); !ok {
		errs = append(errs, "routes must be a list")
	} else {
		for _, o := range rs {
			rm, ok := o.(*Object)
			if !ok {
				errs = append(errs, "route must be an object")
				continue
			}
			r := compileRoute(rm, appMode, cost, &errs)
			if r == nil {
				continue
			}
			if seen[r.Key()] {
				errs = append(errs, r.Key()+": duplicate route")
			}
			seen[r.Key()] = true
			routes = append(routes, r)
			normalized = append(normalized, normalize(rm))
		}
	}
	if len(errs) > 0 {
		return nil, compileErrs(errs)
	}
	sort.SliceStable(routes, func(i, j int) bool { return lessUTF16(routes[i].Key(), routes[j].Key()) })
	nkey := func(m *Object) string { return javaString(m.Get("method")) + " " + javaString(m.Get("path")) }
	sort.SliceStable(normalized, func(i, j int) bool { return lessUTF16(nkey(normalized[i]), nkey(normalized[j])) })
	canon := app.clone()
	nl := make([]any, len(normalized))
	for i, n := range normalized {
		nl[i] = n
	}
	canon.put("routes", nl)
	if !canon.Has("mode") {
		canon.put("mode", "enforce")
	}
	b := Canonical(canon)
	return &ContractSet{Application: application, Release: release, Complete: cs == "complete", Mode: appMode,
		Routes: routes, canonical: b, digest: sha256Hex(b)}, nil
}

func compileRoute(m *Object, appMode Mode, cost int64, errs *[]string) *RouteContract {
	method, path := javaString(m.Get("method")), javaString(m.Get("path"))
	where := method + " " + path
	before := len(*errs)
	add := func(s string) { *errs = append(*errs, where+": "+s) }
	for _, k := range m.Keys {
		if !routeKeys[k] {
			add("unknown key " + k)
		}
	}
	if !methods[method] {
		add("bad method")
	}
	var params []string
	if !strings.HasPrefix(path, "/") {
		add("path must start with /")
	} else if path != "/" {
		for _, seg := range strings.Split(path[1:], "/") {
			if !segmentRe.Matches(seg) {
				add("bad path segment")
			} else if strings.HasPrefix(seg, "{") {
				params = append(params, seg[1:len(seg)-1])
			}
		}
	}
	maxBody, maxDepth := DefaultMaxBody, DefaultMaxDepth
	if m.Has("max_body_bytes") {
		maxBody = posInt(m.Get("max_body_bytes"), where+": max_body_bytes", errs)
	}
	if m.Has("max_depth") {
		maxDepth = posInt(m.Get("max_depth"), where+": max_depth", errs)
	}
	mode := modeOr(m, "mode", appMode.String(), where+": mode", errs)
	ct := ""
	if c := m.Get("content_type"); c != nil {
		if s, ok := c.(string); !ok || strings.Contains(s, ";") || s != strings.ToLower(s) {
			add("bad content_type")
		} else {
			ct = s
		}
	}
	if strings.HasPrefix(ct, "multipart/") {
		add("multipart bodies are not supported yet (BK-G23)")
	}
	opaque := m.Get("body") == "opaque"
	var body *Schema
	if m.Has("body") && !opaque {
		if ct == "" {
			add("body needs content_type")
		} else if ct != ctJSON && ct != ctForm {
			add("only JSON and form bodies have contracts; declare body: opaque")
		}
		body = compileSchema(m.Get("body"), where+" body", errs, cost, maxBody)
		if body != nil && ct == ctForm && !flat(body) {
			add("form body must be a flat object")
		}
		if body != nil && ct == ctForm && body.Kind != KindObject {
			add("form body must be an object")
		}
	} else if ct != "" && !opaque {
		add("content_type without body contract; declare body or body: opaque")
	}
	pathParams, order := paramSchemas(m.Get("path_params"), where+" path_params", errs, cost, MaxTargetLength, false)
	if !sameSet(params, order) {
		add("path_params must match the path template")
	}
	query, _ := paramSchemas(m.Get("query"), where+" query", errs, cost, MaxTargetLength, true)
	var budget *int64
	if m.Has("latency_budget_ms") {
		b := int64(posInt(m.Get("latency_budget_ms"), where+": latency_budget_ms", errs)) * 1_000_000
		budget = &b
	}
	r := &RouteContract{Method: method, Path: path, ContentType: ct, Opaque: opaque, Body: body, PathParams: pathParams,
		paramOrder: order, Query: query, MaxBodyBytes: maxBody, MaxDepth: maxDepth, Mode: mode, LatencyBudgetNanos: budget,
		ResponseHeaders: map[string]string{}}
	if m.Has("response") {
		ro, ok := m.Get("response").(*Object)
		if !ok {
			add("response must be an object")
		} else {
			for _, k := range ro.Keys {
				if k != "content_type" && k != "max_bytes" && k != "headers" {
					add("response: unknown key " + k)
				}
			}
			if s, ok := ro.Get("content_type").(string); ok {
				r.ResponseContentType = s
			}
			if ro.Has("max_bytes") {
				v := int64(posInt(ro.Get("max_bytes"), where+": response.max_bytes", errs))
				r.ResponseMaxBytes = &v
			}
			if hm, ok := ro.Get("headers").(*Object); ok {
				for _, k := range hm.Keys {
					if v, ok := hm.M[k].(string); ok {
						r.ResponseHeaders[k] = v
					} else {
						add("response header values must be strings")
					}
				}
			}
		}
	}
	if len(*errs) != before {
		return nil
	}
	r.segments = strings.Split(path[1:], "/")
	r.keySegments = strings.Split(gate.RouteKey(path)[1:], "/")
	return r
}

func sameSet(a, b []string) bool {
	ma, mb := map[string]bool{}, map[string]bool{}
	for _, x := range a {
		ma[x] = true
	}
	for _, x := range b {
		mb[x] = true
	}
	if len(ma) != len(mb) {
		return false
	}
	for k := range ma {
		if !mb[k] {
			return false
		}
	}
	return true
}

func flat(s *Schema) bool {
	for _, p := range s.Props {
		if p.Kind == KindObject {
			return false
		}
		if p.Kind == KindArray && p.Items != nil && (p.Items.Kind == KindObject || p.Items.Kind == KindArray) {
			return false
		}
	}
	return true
}

func paramSchemas(o any, where string, errs *[]string, cost int64, bound int, arrays bool) (map[string]*Schema, []string) {
	out := map[string]*Schema{}
	if o == nil {
		return out, nil
	}
	m, ok := o.(*Object)
	if !ok {
		*errs = append(*errs, where+" must be an object")
		return out, nil
	}
	var order []string
	for _, k := range m.Keys {
		s := compileSchema(m.M[k], where+"/"+k, errs, cost, bound)
		if s == nil {
			continue
		}
		scalar := s.Kind != KindObject && s.Kind != KindArray
		arr := arrays && s.Kind == KindArray && s.Items != nil && s.Items.Kind != KindObject && s.Items.Kind != KindArray
		if !scalar && !arr {
			msg := where + "/" + k + ": parameters are scalars"
			if arrays {
				msg += " or arrays of scalars"
			}
			*errs = append(*errs, msg)
		}
		out[k] = s
		order = append(order, k)
	}
	return out, order
}

// normalize ordena listas que são conjuntos (required, enum) para a forma canônica.
func normalize(m *Object) *Object {
	out := newObject()
	for _, k := range m.Keys {
		v := m.M[k]
		if l, ok := v.([]any); ok && (k == "required" || k == "enum") {
			s := make([]string, 0, len(l))
			for _, e := range l {
				s = append(s, javaString(e))
			}
			sortUTF16(s)
			nl := make([]any, len(s))
			for i, x := range s {
				nl[i] = x
			}
			v = nl
		} else if o, ok := v.(*Object); ok {
			v = normalize(o)
		}
		out.put(k, v)
	}
	return out
}

func nonEmpty(o any, what string, errs *[]string) string {
	if s, ok := o.(string); ok && s != "" && len([]rune(s)) <= 128 {
		return s
	}
	*errs = append(*errs, what+" must be a non-empty string")
	return ""
}

func modeOr(m *Object, key, def, what string, errs *[]string) Mode {
	v := any(def)
	if m.Has(key) {
		v = m.Get(key)
	}
	md, ok := parseMode(v)
	if !ok {
		*errs = append(*errs, what+" must be off, monitor or enforce")
	}
	return md
}

func posInt(o any, what string, errs *[]string) int {
	if l, ok := o.(int64); ok && l > 0 && l <= 2147483647 {
		return int(l)
	}
	*errs = append(*errs, what+" must be a positive integer")
	return 1
}
