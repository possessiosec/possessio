// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"bufio"
	"context"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/l7"
)

// RouteParams são os limiares da marcação de rotas caras (F2). A estatística é a parte principal e roda sem LLM.
type RouteParams struct {
	MinRequests int     // pedidos mínimos para julgar a rota
	SlowP95Ms   float64 // p95 de duração acima disso: lenta
	LargeP95    float64 // p95 de bytes de resposta acima disso: grande
	TimeoutRate float64 // fração com tempo esgotado no backend (UT ou 504)
	ErrorRate   float64 // fração de 5xx
}

// DefaultRouteParams são os padrões da spec.
func DefaultRouteParams() RouteParams {
	return RouteParams{MinRequests: 100, SlowP95Ms: 1000, LargeP95: 1 << 20, TimeoutRate: 0.01, ErrorRate: 0.05}
}

// RouteCandidate é uma rota que parece cara.
type RouteCandidate struct {
	Route          string   `json:"route"`
	Requests       int      `json:"requests"`
	P50Ms          float64  `json:"p50_ms"`
	P95Ms          float64  `json:"p95_ms"`
	P99Ms          float64  `json:"p99_ms"`
	BytesP95       float64  `json:"bytes_p95"`
	Rate5xx        float64  `json:"rate_5xx"`
	RateTimeout    float64  `json:"rate_timeout"`
	Reasons        []string `json:"reasons"`
	Score          float64  `json:"score"`
	SuggestedClass string   `json:"suggested_class"`
	EnvoyLine      string   `json:"envoy_line"`
	AIRank         int      `json:"ai_rank,omitempty"`
	AIExplanation  string   `json:"ai_explanation,omitempty"`
}

// RouteReport é o rascunho da F2: o admin aplica a linha da classe na rota e renderiza com possessio-l7 (BK-L7-28).
type RouteReport struct {
	Format      string           `json:"format"`
	GeneratedAt string           `json:"generated_at"`
	Joined      int              `json:"joined_requests"`
	Candidates  []RouteCandidate `json:"candidates"`
	AIUsed      bool             `json:"ai_used"`
	AINote      string           `json:"ai_note,omitempty"`
}

type routeObs struct {
	method, route string
	status        int
}

type accessObs struct {
	code             int
	flags            string
	duration, bytesO float64
	hasDur, hasBytes bool
}

func lines(r io.Reader, f func(string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 256<<10)
	for sc.Scan() {
		f(sc.Text())
	}
	return sc.Err()
}

// httpCode devolve o código HTTP (0 a 999) de um número lido do log; fora disso, ou não numérico, 0 e false. O limite
// vem antes da conversão para int, no tipo de origem: nada estoura int em plataforma de 32 bits.
func httpCode(v any) (int, bool) {
	switch x := v.(type) {
	case int64:
		if x >= 0 && x <= 999 {
			return int(x), true
		}
	case float64:
		if x >= 0 && x <= 999 { // dentro do intervalo, int64 é exato; o int sai pelo caso de cima
			return httpCode(int64(x))
		}
	case string:
		if f, err := strconv.ParseFloat(x, 64); err == nil && f >= 0 && f <= 999 {
			return httpCode(int64(f))
		}
	}
	return 0, false
}

func numField(v any) (float64, bool) {
	switch x := v.(type) {
	case int64:
		return float64(x), x >= 0
	case float64:
		return x, x >= 0 && !math.IsNaN(x)
	case string:
		f, err := strconv.ParseFloat(x, 64)
		return f, err == nil && f >= 0
	}
	return 0, false
}

// ReadGateRoutes lê o log de decisão do gate: rid → método e rota declarada.
func ReadGateRoutes(r io.Reader) (map[string]routeObs, error) {
	out := map[string]routeObs{}
	err := lines(r, func(l string) {
		m, err := jsonstrict.ParseObject(strings.TrimSpace(l))
		if err != nil {
			return
		}
		rid, _ := m["rid"].(string)
		htm, _ := m["htm"].(string)
		route, _ := m["route"].(string)
		st, _ := m["status"].(int64)
		status, ok := httpCode(st)
		if rid == "" || htm == "" || route == "" || !ok {
			return
		}
		out[rid] = routeObs{method: htm, route: route, status: status}
	})
	return out, err
}

// ReadAccess lê o access log JSON de referência do Envoy: rid → código, flags, duração e bytes de resposta.
func ReadAccess(r io.Reader) (map[string]accessObs, error) {
	out := map[string]accessObs{}
	err := lines(r, func(l string) {
		m, err := jsonstrict.ParseObject(strings.TrimSpace(l))
		if err != nil {
			return
		}
		rid, _ := m["request_id"].(string)
		if rid == "" || rid == "-" {
			return
		}
		a := accessObs{}
		a.code, _ = httpCode(m["code"])
		a.flags, _ = m["flags"].(string)
		a.duration, a.hasDur = numField(m["duration"])
		a.bytesO, a.hasBytes = numField(m["bytes_out"])
		out[rid] = a
	})
	return out, err
}

func pct(xs []float64, p float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	i := int(math.Ceil(p*float64(len(xs)))) - 1
	if i < 0 {
		i = 0
	}
	return xs[i]
}

// ExpensiveRoutes junta os dois logs pelo rid e aponta as rotas caras. Determinístico.
func ExpensiveRoutes(gate map[string]routeObs, access map[string]accessObs, p RouteParams) ([]RouteCandidate, int) {
	type agg struct {
		dur, bytes        []float64
		n, err5, timeouts int
	}
	by := map[string]*agg{}
	joined := 0
	for rid, g := range gate {
		a, ok := access[rid]
		if !ok {
			continue
		}
		joined++
		key := RouteKey(g.method, g.route)
		x := by[key]
		if x == nil {
			x = &agg{}
			by[key] = x
		}
		x.n++
		if a.hasDur {
			x.dur = append(x.dur, a.duration)
		}
		if a.hasBytes {
			x.bytes = append(x.bytes, a.bytesO)
		}
		if a.code >= 500 {
			x.err5++
		}
		if strings.Contains(a.flags, "UT") || a.code == 504 {
			x.timeouts++
		}
	}
	var out []RouteCandidate
	for key, x := range by {
		if x.n < p.MinRequests {
			continue
		}
		sort.Float64s(x.dur)
		sort.Float64s(x.bytes)
		c := RouteCandidate{Route: key, Requests: x.n, P50Ms: pct(x.dur, .5), P95Ms: pct(x.dur, .95), P99Ms: pct(x.dur, .99),
			BytesP95: pct(x.bytes, .95), Rate5xx: float64(x.err5) / float64(x.n), RateTimeout: float64(x.timeouts) / float64(x.n)}
		score := 0.0
		check := func(v, limit float64, reason string) {
			if limit > 0 && v >= limit {
				c.Reasons = append(c.Reasons, reason)
			}
			if limit > 0 {
				score = math.Max(score, v/limit)
			}
		}
		check(c.P95Ms, p.SlowP95Ms, "slow")
		check(c.BytesP95, p.LargeP95, "large")
		check(c.RateTimeout, p.TimeoutRate, "timeouts")
		check(c.Rate5xx, p.ErrorRate, "errors")
		if len(c.Reasons) == 0 {
			continue
		}
		c.Score = math.Round(score*100) / 100
		// A classe mais apertada que a referência já tem; a linha é a que o renderizador do l7 reconhece.
		c.SuggestedClass = "sensitive"
		c.EnvoyLine = l7.RouteClassLine(c.SuggestedClass)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Route < out[j].Route
	})
	return out, joined
}

var routesSchema = Obj(map[string]*Schema{
	"routes": Arr(50, Obj(map[string]*Schema{
		"route":       Str(300, "route exactly as given in the data"),
		"rank":        Int(1, 100, "1 is the route to protect first"),
		"explanation": Str(600, "why this route is expensive for the backend, in plain language"),
	})),
})

const routesTask = `Task: these routes of a protected web application were flagged by statistics as expensive for the ` +
	`backend (slow, large responses, timeouts or errors). For each route in the data, rank it and explain in plain ` +
	`language, for an administrator, why it is likely expensive (for example a report export or a search). Use only ` +
	`routes that appear in the data. You cannot add, remove or loosen any limit; a person decides.`

// RunRoutes é a F2 inteira: estatística e, se houver LLM e orçamento, explicação e ordem. Rota que a IA inventar é
// descartada (BK-LLM32: a IA não acrescenta candidata).
func (a *Advisor) RunRoutes(ctx context.Context, gateLog, accessLog io.Reader, p RouteParams) (*RouteReport, error) {
	g, err := ReadGateRoutes(gateLog)
	if err != nil {
		return nil, err
	}
	ac, err := ReadAccess(accessLog)
	if err != nil {
		return nil, err
	}
	cands, joined := ExpensiveRoutes(g, ac, p)
	rep := &RouteReport{Format: "possessio-advisor-routes/1", GeneratedAt: a.Now().UTC().Format(time.RFC3339), Joined: joined, Candidates: cands}
	if len(cands) == 0 {
		return rep, nil
	}
	data := make([]map[string]any, 0, len(cands))
	for _, c := range cands {
		data = append(data, map[string]any{"route": c.Route, "requests": c.Requests, "p95_ms": c.P95Ms,
			"bytes_p95": c.BytesP95, "rate_5xx": c.Rate5xx, "rate_timeout": c.RateTimeout, "reasons": c.Reasons})
	}
	obj, err := a.Ask(ctx, FeatRoutes, routesTask, map[string]any{"routes": data}, routesSchema, 4096)
	if err != nil {
		rep.AINote = aiNote(err)
		return rep, nil
	}
	idx := map[string]int{}
	for i, c := range cands {
		idx[c.Route] = i
	}
	dropped := 0
	for _, r := range ga(obj, "routes") {
		i, ok := idx[gs(r, "route")]
		if !ok {
			dropped++
			continue
		}
		rep.Candidates[i].AIRank = gi(r, "rank")
		rep.Candidates[i].AIExplanation = gs(r, "explanation")
	}
	rep.AIUsed = true
	rep.AINote = OpinionNote
	if dropped > 0 {
		a.Draft(FeatRoutes, false, "unknown_route")
	} else {
		a.Draft(FeatRoutes, true, "")
	}
	return rep, nil
}

// OpinionNote acompanha todo texto da IA (BK-LLM33).
const OpinionNote = "AI opinion, not verified"

func aiNote(err error) string {
	switch {
	case err == nil:
		return ""
	case err == ErrDisabled:
		return "AI not enabled for this feature"
	case err == ErrBudget:
		return "AI budget exhausted"
	case err == ErrBatch:
		return "AI call ceiling of this batch reached"
	}
	return "AI unavailable; deterministic result only"
}

// RouteKeys devolve as rotas distintas vistas no log do gate, em ordem.
func RouteKeys(gate map[string]routeObs) []string {
	seen := map[string]bool{}
	for _, g := range gate {
		seen[RouteKey(g.method, g.route)] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
