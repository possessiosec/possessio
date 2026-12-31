// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package guard é o possessio-guard (S-0014): contratos por rota que só
// restringem, recusa de entrada ambígua (BK-G20), patches virtuais assinados (BK-G30..G35) e pacote de política
// verificado (BK-R, BK-G81). Avalia depois de identidade e posse (BK-E21) e só lê a requisição: o veredito diz
// se repassa os bytes originais (BK-G21). Os casos ficam em java/guard/src/test/resources; as ferramentas de
// autoria (learner, importador OpenAPI, promoter, ciclo de vida do patch) ficam no módulo de autoria do guard.
package guard

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Violation é o motivo tipado, o status HTTP, o tipo e o caminho do campo. Nunca guarda o valor (BK-G14, BK-G92).
type Violation struct {
	Reason string
	Status int
	Type   string
	Path   string
}

func contractV(t, p string) *Violation { return &Violation{"contract_violation", 400, t, p} }

func ambiguousV(t, p string) *Violation { return &Violation{"ambiguous_input", 400, t, p} }

// Action é o veredito.
type Action int

const (
	Allow Action = iota
	Deny
	StepUp
)

func (a Action) String() string { return [...]string{"ALLOW", "DENY", "STEP_UP"}[a] }

// Decision é o veredito do guard. Allow repassa a requisição original sem mudar nada (BK-G21); Deny responde
// Status com Reason e o caminho do campo, nunca o valor (BK-G14); StepUp pede reautenticação (BK-W).
type Decision struct {
	Action    Action
	Status    int
	Reason    string
	Violation string
	FieldPath string
	WouldDeny []Violation // o que o enforce recusaria, registrado em monitor (BK-G13)
}

func allowD(would []Violation) Decision {
	return Decision{Action: Allow, Status: 200, WouldDeny: would}
}

func denyD(v *Violation) Decision {
	return Decision{Action: Deny, Status: v.Status, Reason: v.Reason, Violation: v.Type, FieldPath: v.Path}
}

func stepUpD(v *Violation) Decision {
	return Decision{Action: StepUp, Status: 401, Reason: "step_up_required", Violation: v.Type, FieldPath: v.Path}
}

// Unavailable é a recusa sem política ou com falha interna (BK-G90, BK-X5).
func Unavailable() Decision { return Decision{Action: Deny, Status: 503, Reason: "guard_unavailable"} }

// Forwards diz se repassa.
func (d Decision) Forwards() bool { return d.Action == Allow }

func (d Decision) String() string {
	return fmt.Sprintf("Decision[%s, %d, %s, %s, %s, %d would_deny]", d.Action, d.Status, d.Reason, d.Violation, d.FieldPath, len(d.WouldDeny))
}

// GateReason é o motivo no formato <etapa>.<motivo> do gate.
func (d Decision) GateReason() string {
	if d.Reason == "" {
		return ""
	}
	return "guard." + d.Reason
}

// ResponseBody é o corpo JSON da recusa: motivo, tipo e caminho; nunca o valor (BK-G14).
func (d Decision) ResponseBody() string {
	var sb strings.Builder
	sb.WriteString(`{"error":`)
	canonStr(&sb, d.Reason)
	if d.Violation != "" {
		sb.WriteString(`,"violation":`)
		canonStr(&sb, d.Violation)
	}
	if d.FieldPath != "" {
		sb.WriteString(`,"field":`)
		canonStr(&sb, d.FieldPath)
	}
	sb.WriteByte('}')
	return sb.String()
}

// Options são as opções de avaliação que não vêm do contrato.
type Options struct {
	LatencyBudgetOverride *time.Duration
	RequireSeenBody       bool // corpo que a borda não entregou inteiro viola o contrato que declara corpo (BK-G95)
	patchesOnly           bool // release antiga ainda não confirmada como fora: só os patches valem (BK-G51)
}

func (o Options) budgetFor(r *RouteContract) *time.Duration {
	if o.LatencyBudgetOverride != nil {
		return o.LatencyBudgetOverride
	}
	if r == nil || r.LatencyBudgetNanos == nil {
		return nil
	}
	d := time.Duration(*r.LatencyBudgetNanos)
	return &d
}

// Policy é o que o guard aplica: contratos de uma release, patches virtuais e opções. Imutável.
type Policy struct {
	Contracts *ContractSet
	Patches   []*VirtualPatch
	Options   Options
}

// Event é o evento de telemetria e auditoria: só identificadores, tipos e caminhos declarados (BK-G92).
type Event struct{ Kind, Application, Release, Subject, Detail, Path string }

func (e Event) String() string {
	return "GuardEvent[kind=" + e.Kind + ", application=" + e.Application + ", release=" + e.Release + ", subject=" +
		e.Subject + ", detail=" + e.Detail + ", path=" + e.Path + "]"
}

// Telemetry é o destino da telemetria. Falha (pânico) aqui nunca muda uma decisão (BK-G90).
type Telemetry interface {
	Event(Event)
	Latency(route string, d time.Duration)
}

// Guard é o avaliador, sem estado: a política vem de fora.
type Guard struct{ t Telemetry }

// New cria o avaliador.
func New(t Telemetry) *Guard { return &Guard{t} }

func (g *Guard) emit(kind string, c *ContractSet, subject, detail, path string) {
	defer func() { _ = recover() }()
	g.t.Event(Event{kind, c.Application, c.Release, subject, detail, path})
}

func (g *Guard) latency(key string, d time.Duration) {
	defer func() { _ = recover() }()
	g.t.Latency(key, d)
}

// Evaluate avalia. Ordem: ambiguidade de alvo e cabeçalhos, rota, parâmetros, corpo, patches.
func (g *Guard) Evaluate(p *Policy, r *Request) Decision {
	t0 := time.Now()
	e := &eval{g: g, policy: p, set: p.Contracts, r: r, pathValues: map[string]string{}, bodyReadable: true}
	defer func() {
		dt := time.Since(t0)
		key := "unmatched"
		if e.route != nil {
			key = e.route.Key()
		}
		g.latency(key, dt)
		if b := p.Options.budgetFor(e.route); b != nil && dt > *b {
			g.emit("latency_budget_exceeded", p.Contracts, key, "latency", "")
		}
	}()
	return e.run()
}

type eval struct {
	g            *Guard
	policy       *Policy
	set          *ContractSet
	r            *Request
	route        *RouteContract
	jsonBody     any
	hasJSON      bool
	formPairs    []pair
	hasForm      bool
	pathValues   map[string]string
	bodyTried    bool
	bodyReadable bool
}

func (e *eval) run() Decision {
	if e.set.Mode == Off {
		return allowD(nil)
	}
	t, err := parseTarget(e.r.target)
	badTarget := err != nil
	if err == nil {
		err = e.headers()
		if err != nil {
			// cabeçalhos ambíguos: o guard não sabe o que o backend lê do corpo, então o corpo é ilegível para os
			// patches (A1); o veredito do conjunto não encerra antes dos patches em enforce (P-E)
			e.bodyTried, e.bodyReadable = true, false
		}
	}
	if err != nil {
		a := err.(*Ambiguous)
		d := e.verdict(e.set.Mode, ambiguousV(a.Type, a.Path), "unmatched")
		if !d.Forwards() {
			return d
		}
		if badTarget {
			return e.ambiguousTarget(d)
		}
		route, _, _ := e.set.match(e.r.method, t)
		if route == nil {
			return d
		}
		e.route = route
		e.pathValuesOnly(t)
		return e.patches(t, d.WouldDeny)
	}
	route, known, exact := e.set.match(e.r.method, t)
	e.route = route
	if e.set.Complete && !exact {
		// a grafia não declarada continua rota desconhecida; se o conjunto só observa, os patches da rota que a
		// aplicação leria ainda valem (BK-G97)
		d := e.verdict(e.set.Mode, &Violation{"unknown_route", 404, "unknown_route", ""}, "unmatched")
		if route == nil || !d.Forwards() {
			return d
		}
		e.pathValuesOnly(t)
		return e.patches(t, d.WouldDeny)
	}
	if route == nil {
		if known {
			return e.verdict(e.set.Mode, &Violation{"method_not_allowed", 405, "method", ""}, "unmatched")
		}
		if !e.policy.Options.patchesOnly {
			e.g.emit("unknown_route_seen", e.set, e.r.method, "unknown_route", "")
		}
		return allowD(nil)
	}
	// contrato off na rota desliga o contrato, não os patches: cada patch segue o próprio modo (P-E)
	var cv *Violation
	if route.Mode == Off {
		e.pathValuesOnly(t)
	} else {
		cv = e.check(t)
	}
	var would []Violation
	if cv != nil && e.policy.Options.patchesOnly {
		cv = nil
	}
	if cv != nil {
		if route.Mode == Enforce {
			return e.verdict(Enforce, cv, route.Key())
		}
		e.g.emit("would_deny", e.set, route.Key(), cv.Type, cv.Path)
		would = append(would, *cv)
	}
	return e.patches(t, would)
}

// ambiguousTarget: alvo ambíguo não casa rota, e o backend pode ler nele qualquer rota do mesmo método. Um patch
// ativo em enforce do conjunto para esse método recusa (P-E); os demais ficam no veredito do conjunto já dado.
func (e *eval) ambiguousTarget(d Decision) Decision {
	for _, p := range e.policy.Patches {
		if p.Retired || p.Mode != Enforce || p.Application != e.set.Application || p.Release != e.set.Release ||
			!strings.HasPrefix(p.RouteKey, e.r.method+" ") {
			continue
		}
		return e.verdict(Enforce, p.violation(), p.RouteKey)
	}
	return d
}

// patches aplica cada patch da rota no próprio modo, depois do contrato, qualquer que seja o veredito dele.
func (e *eval) patches(t *target, would []Violation) Decision {
	route := e.route
	for _, p := range e.policy.Patches {
		if !p.appliesTo(e.set, route) {
			continue
		}
		// o corpo é lido para o patch mesmo quando o contrato parou antes (A1, ST-117); corpo que não se pôde ler
		// conta como acerto, para um patch em enforce nunca virar passagem livre
		unreadable := p.readsBody() && !e.bodyForPatches()
		if !unreadable && !p.hits(e.jsonBody, e.hasJSON, e.formPairs, e.hasForm, t.query, e.pathValues) {
			continue
		}
		pv := p.violation()
		if p.Mode == Enforce {
			return e.verdict(Enforce, pv, route.Key())
		}
		e.g.emit("would_deny", e.set, route.Key(), pv.Type, pv.Path)
		would = append(would, *pv)
	}
	return allowD(would)
}

func (e *eval) verdict(mode Mode, v *Violation, subject string) Decision {
	if v == nil || mode == Off {
		return allowD(nil)
	}
	if e.policy.Options.patchesOnly && v.Reason != "virtual_patch" && v.Reason != "step_up_required" {
		return allowD(nil)
	}
	if mode == Monitor {
		e.g.emit("would_deny", e.set, subject, v.Type, v.Path)
		return allowD([]Violation{*v})
	}
	e.g.emit("deny", e.set, subject, v.Type, v.Path)
	if v.Status == 401 {
		return stepUpD(v)
	}
	return denyD(v)
}

var reContentLength = func(s string) bool {
	if len(s) < 1 || len(s) > 15 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (e *eval) headers() error {
	for _, h := range e.r.headers {
		for k := 0; k < len(h[1]); k++ {
			c := h[1][k]
			if (c < 0x20 && c != '\t') || c == 0x7f {
				return amb("header_control", "header")
			}
		}
	}
	cl, te := e.r.Values("content-length"), e.r.Values("transfer-encoding")
	if len(cl) > 1 {
		return amb("duplicate_content_length", "header:content-length")
	}
	if len(cl) > 0 && len(te) > 0 {
		return amb("cl_and_te", "header:transfer-encoding")
	}
	// só "chunked" em ASCII: o K de Kelvin (U+212A) não casa com "k"
	if len(te) > 1 || (len(te) == 1 && lowerASCII(javaTrim(te[0])) != "chunked") {
		return amb("unsupported_transfer_encoding", "header:transfer-encoding")
	}
	if len(cl) == 1 {
		v := javaTrim(cl[0])
		if !reContentLength(v) {
			return amb("content_length_mismatch", "header:content-length")
		}
		if e.r.BodyAvailable() {
			n, _ := strconv.ParseInt(v, 10, 64)
			if n != int64(len(e.r.RawBody())) {
				return amb("content_length_mismatch", "header:content-length")
			}
		}
	}
	ct := e.r.Values("content-type")
	if len(ct) > 1 || (len(ct) == 1 && strings.IndexByte(ct[0], ',') >= 0) {
		return amb("multiple_content_type", "header:content-type")
	}
	ce := e.r.Values("content-encoding")
	if len(ce) > 1 || (len(ce) == 1 && strings.IndexByte(ce[0], ',') >= 0) {
		return amb("nested_content_encoding", "header:content-encoding")
	}
	if len(ce) == 1 && lowerASCII(javaTrim(ce[0])) != "identity" {
		return amb("unsupported_content_encoding", "header:content-encoding")
	}
	return nil
}

// pathValuesOnly só extrai os parâmetros de caminho, sem validar (rota com contrato off, P-E).
func (e *eval) pathValuesOnly(t *target) {
	for k, seg := range e.route.segments {
		if strings.HasPrefix(seg, "{") {
			e.pathValues[seg[1:len(seg)-1]] = t.segments[k]
		}
	}
}

// bodyForPatches garante o corpo lido para os patches, independente de onde o contrato parou. false quando o
// corpo não pôde ser lido: só cabeçalhos sem Content-Length: 0 explícito, cabeçalhos ambíguos, JSON ou
// formulário ambíguo, tipo desconhecido ou acima do limite da rota.
func (e *eval) bodyForPatches() bool {
	if e.bodyTried {
		return e.bodyReadable
	}
	e.bodyTried = true
	if e.hasJSON || e.hasForm {
		return true
	}
	if !e.r.BodyAvailable() {
		// sem corpo visto, só um Content-Length: 0 explícito prova que não há corpo: sem Content-Length nem
		// Transfer-Encoding o HTTP/2 (e o Envoy sem with_request_body) ainda leva corpo (BAT-GATE-03)
		cl, te := e.r.Values("content-length"), e.r.Values("transfer-encoding")
		e.bodyReadable = len(te) == 0 && len(cl) == 1 && javaTrim(cl[0]) == "0"
		return e.bodyReadable
	}
	b := e.r.RawBody()
	if len(b) == 0 {
		return true
	}
	limit := e.route.MaxBodyBytes
	if limit < DefaultMaxBody {
		limit = DefaultMaxBody
	}
	e.bodyReadable = false
	if len(b) > limit {
		return false
	}
	typ := ""
	if cts := e.r.Values("content-type"); len(cts) == 1 {
		typ = mediaType(cts[0])
	}
	switch typ {
	case ctJSON:
		if v, err := parseBody(b, e.route.MaxDepth); err == nil {
			e.jsonBody, e.hasJSON, e.bodyReadable = v, true, true
		}
	case ctForm:
		if p, err := parseForm(b); err == nil {
			e.formPairs, e.hasForm, e.bodyReadable = p, true, true
		}
	}
	return e.bodyReadable
}

func mediaType(h string) string {
	t, _, _ := strings.Cut(h, ";")
	return lowerASCII(javaTrim(t))
}

func (e *eval) check(t *target) *Violation {
	for k, seg := range e.route.segments {
		if !strings.HasPrefix(seg, "{") {
			continue
		}
		name := seg[1 : len(seg)-1]
		e.pathValues[name] = t.segments[k]
		if v := e.route.PathParams[name].validateText(t.segments[k], "path:"+name); v != nil {
			return v
		}
	}
	if q := params(t.query, e.route.Query, "query:", "query"); q != nil {
		return q
	}
	return e.body()
}

// params valida query ou formulário: repetição só quando declarada como array (BK-G20).
func params(ps []pair, decl map[string]*Schema, prefix, unknownPath string) *Violation {
	var order []string
	grouped := map[string][]string{}
	for _, p := range ps {
		if decl[p.k] == nil {
			return contractV("additional_field", unknownPath)
		}
		if _, ok := grouped[p.k]; !ok {
			order = append(order, p.k)
		}
		grouped[p.k] = append(grouped[p.k], p.v)
	}
	for _, k := range order {
		s, vs, path := decl[k], grouped[k], prefix+k
		if s.Kind == KindArray {
			if s.MaxItems != nil && len(vs) > *s.MaxItems {
				return contractV("max_items", path)
			}
			for _, v := range vs {
				if x := s.Items.validateText(v, path); x != nil {
					return x
				}
			}
		} else {
			if len(vs) > 1 {
				return ambiguousV("duplicate_parameter", path)
			}
			if x := s.validateText(vs[0], path); x != nil {
				return x
			}
		}
	}
	return nil
}

func (e *eval) body() *Violation {
	if !e.r.BodyAvailable() {
		return e.unseenBody()
	}
	b := e.r.RawBody()
	cts := e.r.Values("content-type")
	rt := e.route
	if rt.ContentType == "" {
		if len(b) == 0 {
			return nil
		}
		return &Violation{"unsupported_media_type", 415, "unexpected_body", ""}
	}
	if len(b) > rt.MaxBodyBytes {
		return &Violation{"body_too_large", 413, "max_body_bytes", ""}
	}
	if len(cts) == 0 {
		if len(b) == 0 && rt.Opaque {
			return nil
		}
		return &Violation{"unsupported_media_type", 415, "missing_content_type", ""}
	}
	if v := e.mediaTypeCheck(cts[0]); v != nil {
		return v
	}
	if rt.Opaque {
		return nil
	}
	if rt.ContentType == ctJSON {
		if len(b) == 0 {
			return contractV("missing_body", "/")
		}
		v, err := parseBody(b, rt.MaxDepth)
		if err != nil {
			return ambiguousV(err.(*Ambiguous).Type, "/")
		}
		e.jsonBody, e.hasJSON = v, true
		return rt.Body.validate(v, "/")
	}
	ps, err := parseForm(b)
	if err != nil {
		return ambiguousV(err.(*Ambiguous).Type, "/")
	}
	e.formPairs, e.hasForm = ps, true
	s := rt.Body
	if s.MaxFields != nil && len(ps) > *s.MaxFields {
		return contractV("max_fields", "/")
	}
	if !s.AdditionalAllowed {
		if x := params(ps, s.Props, "/", "/"); x != nil {
			return x
		}
	}
	for _, req := range s.Required {
		present := false
		for _, p := range ps {
			if p.k == req {
				present = true
			}
		}
		if !present {
			return contractV("required", "/"+req)
		}
	}
	return nil
}

// unseenBody: sem RequireSeenBody, valem só cabeçalhos, caminho e query (BK-G22). Com ele, a rota que declara corpo não
// passa sem que o corpo inteiro tenha sido conferido, e a que não declara não passa com um corpo cortado ou anunciado.
func (e *eval) unseenBody() *Violation {
	rt := e.route
	if !e.policy.Options.RequireSeenBody || rt.Opaque {
		return nil
	}
	cl := e.r.Values("content-length")
	announced := e.r.cut || len(e.r.Values("transfer-encoding")) > 0 || len(cl) == 1 && javaTrim(cl[0]) != "0"
	switch {
	case announced:
		return &Violation{"body_not_inspected", 413, "body_not_inspected", ""}
	case rt.ContentType != "":
		return contractV("missing_body", "/")
	}
	return nil
}

func (e *eval) mediaTypeCheck(h string) *Violation {
	parts := strings.Split(h, ";")
	if lowerASCII(javaTrim(parts[0])) != e.route.ContentType {
		return &Violation{"unsupported_media_type", 415, "content_type", ""}
	}
	for _, p := range parts[1:] {
		if lowerASCII(javaTrim(p)) != "charset=utf-8" || e.route.Opaque {
			return &Violation{"unsupported_media_type", 415, "charset", ""}
		}
	}
	return nil
}

// ---- telemetria em memória ----

// RecordingTelemetry guarda eventos e latências (testes, laboratório, doctor).
type RecordingTelemetry struct {
	mu        sync.Mutex
	events    []Event
	latencies map[string][]time.Duration
}

// Event registra.
func (t *RecordingTelemetry) Event(e Event) {
	t.mu.Lock()
	t.events = append(t.events, e)
	t.mu.Unlock()
}

// Latency registra.
func (t *RecordingTelemetry) Latency(route string, d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.latencies == nil {
		t.latencies = map[string][]time.Duration{}
	}
	t.latencies[route] = append(t.latencies[route], d)
}

// Events devolve uma cópia.
func (t *RecordingTelemetry) Events() []Event {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]Event(nil), t.events...)
}

// Percentile é o percentil p (0..100) da rota, ou 0 sem amostras.
func (t *RecordingTelemetry) Percentile(route string, p int) time.Duration {
	t.mu.Lock()
	s := append([]time.Duration(nil), t.latencies[route]...)
	t.mu.Unlock()
	if len(s) == 0 {
		return 0
	}
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	idx := (p*len(s)+99)/100 - 1
	if idx < 0 {
		idx = 0
	}
	if idx > len(s)-1 {
		idx = len(s) - 1
	}
	return s[idx]
}

// Dump é o texto dos eventos.
func (t *RecordingTelemetry) Dump() string { return fmt.Sprint(t.Events()) }

// ---- serviço ----

// Service é o guard com a política em vigor. Sem política, ou com falha interna, responde 503 guard_unavailable:
// nada chega ao backend (BK-G90, BK-X5). Um pacote novo entra inteiro, verificado, ou não entra.
type Service struct {
	guard    *Guard
	t        Telemetry
	verifier *Verifier
	mu       sync.RWMutex
	current  *Policy
}

// NewService cria o serviço; verifier pode ser nil (sem pacote assinado).
func NewService(t Telemetry, v *Verifier) *Service { return &Service{guard: New(t), t: t, verifier: v} }

// Install instala uma política já verificada (laboratório, testes, embutido).
func (s *Service) Install(p *Policy) { s.mu.Lock(); s.current = p; s.mu.Unlock() }

// Current devolve a política em vigor.
func (s *Service) Current() *Policy { s.mu.RLock(); defer s.mu.RUnlock(); return s.current }

// InstallBundle verifica e instala um pacote; false se recusado, e o anterior continua valendo.
func (s *Service) InstallBundle(env *SignedEnvelope) bool {
	if s.verifier == nil {
		panic("sem verificador de pacote")
	}
	p, err := s.verifier.Accept(env)
	if err != nil {
		func() {
			defer func() { _ = recover() }()
			s.t.Event(Event{"bundle_refused", "", "", "bundle", "refused", ""})
		}()
		return false
	}
	s.Install(p)
	return true
}

// Evaluate avalia com a política em vigor; pânico interno vira 503.
func (s *Service) Evaluate(r *Request) (d Decision) {
	p := s.Current()
	if p == nil {
		return Unavailable()
	}
	defer func() {
		if x := recover(); x != nil {
			d = Unavailable()
		}
	}()
	return s.guard.Evaluate(p, r)
}

// OpaqueRoutes são as rotas com body: opaque, onde só cabeçalhos, caminho, query e tamanho valem (BK-G22, doctor).
func OpaqueRoutes(c *ContractSet) []string {
	var out []string
	for _, r := range c.Routes {
		if r.Opaque {
			out = append(out, r.Key())
		}
	}
	return out
}
