// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"bytes"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/deceive/schema"
)

// SourceClass é a classe de origem das métricas (BK-V40): nunca a origem em si.
type SourceClass int

const (
	LLMAgentClass SourceClass = iota
	AutomatedClass
	UnknownClass
)

var classLabels = [...]string{"llm_agent", "automated", "unknown"}

// Label é o rótulo em minúsculas.
func (c SourceClass) Label() string { return classLabels[c] }

func (c SourceClass) String() string { return c.Label() }

type acc struct {
	sessions, dwellMillis, requests, tokens, cpuNanos int64
	maxDepth                                          int
	abandonment                                       map[string]int64
}

// Metrics são as métricas da seção 7 (BK-V40), por rota e classe de origem, sem dado pessoal: tempo de
// permanência, requisições, profundidade, tokens estimados do atacante (caracteres servidos a agentes de LLM ÷ 4),
// ponto de abandono, canaries disparados, falsos positivos, nosso custo de CPU e a razão tempo ganho ÷ CPU nossa.
type Metrics struct {
	mu      sync.Mutex
	byClass map[string]*acc
	byRoute map[string]*[2]int64
	cost    map[string]*costAcc
}

// NewMetrics cria as métricas vazias.
func NewMetrics() *Metrics {
	return &Metrics{byClass: map[string]*acc{}, byRoute: map[string]*[2]int64{}}
}

// SessionEnded registra uma sessão encerrada.
func (m *Metrics) SessionEnded(route string, c SourceClass, dwell time.Duration, requests int64, depth int, charsServed int64, abandonedAt Stage, ourCPU time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := route + "\x00" + c.Label()
	a := m.byClass[k]
	if a == nil {
		a = &acc{abandonment: map[string]int64{}}
		m.byClass[k] = a
	}
	a.sessions++
	a.dwellMillis += dwell.Milliseconds()
	a.requests += requests
	a.maxDepth = max(a.maxDepth, depth)
	if c == LLMAgentClass {
		a.tokens += charsServed / 4
	}
	a.cpuNanos += ourCPU.Nanoseconds()
	a.abandonment[strings.ToLower(abandonedAt.String())]++
}

func (m *Metrics) route(r string) *[2]int64 {
	v := m.byRoute[r]
	if v == nil {
		v = &[2]int64{}
		m.byRoute[r] = v
	}
	return v
}

// CanaryTriggered conta um canary usado.
func (m *Metrics) CanaryTriggered(route string) { m.mu.Lock(); m.route(route)[0]++; m.mu.Unlock() }

// FalsePositive conta um falso positivo.
func (m *Metrics) FalsePositive(route string) { m.mu.Lock(); m.route(route)[1]++; m.mu.Unlock() }

// TimeGainedRatio é o tempo do atacante ÷ CPU nossa.
func (m *Metrics) TimeGainedRatio(route string, c SourceClass) float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.byClass[route+"\x00"+c.Label()]
	if a == nil || a.cpuNanos == 0 {
		return 0
	}
	return float64(a.dwellMillis) * 1_000_000.0 / float64(a.cpuNanos)
}

// Prometheus exporta no formato de texto do Prometheus, em ordem estável.
func (m *Metrics) Prometheus() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var b strings.Builder
	for _, k := range sortedKeys(m.byClass) {
		route, class, _ := strings.Cut(k, "\x00")
		l := `{route="` + esc(route) + `",source_class="` + class + `"}`
		a := m.byClass[k]
		line(&b, "possessio_deceive_sessions_total", l, float64(a.sessions))
		line(&b, "possessio_deceive_dwell_seconds_total", l, float64(a.dwellMillis)/1000.0)
		line(&b, "possessio_deceive_requests_total", l, float64(a.requests))
		line(&b, "possessio_deceive_max_depth", l, float64(a.maxDepth))
		line(&b, "possessio_deceive_estimated_attacker_tokens_total", l, float64(a.tokens))
		line(&b, "possessio_deceive_our_cpu_seconds_total", l, float64(a.cpuNanos)/1e9)
		for _, st := range sortedKeys(a.abandonment) {
			line(&b, "possessio_deceive_abandonment_total", l[:len(l)-1]+`,stage="`+st+`"}`, float64(a.abandonment[st]))
		}
	}
	for _, r := range sortedKeys(m.byRoute) {
		l := `{route="` + esc(r) + `"}`
		line(&b, "possessio_deceive_canary_triggered_total", l, float64(m.byRoute[r][0]))
		line(&b, "possessio_deceive_false_positives_total", l, float64(m.byRoute[r][1]))
	}
	m.costPrometheus(&b)
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func line(b *strings.Builder, name, labels string, v float64) {
	b.WriteString(name)
	b.WriteString(labels)
	b.WriteByte(' ')
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		b.WriteString(strconv.FormatInt(int64(v), 10))
	} else {
		b.WriteString(strconv.FormatFloat(v, 'g', -1, 64))
	}
	b.WriteByte('\n')
}

var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func esc(s string) string { return escaper.Replace(s) }

// Indicator vai para o SIEM, o SOC e, depois de revisão, regras de WAF (BK-V42). Session é o id opaco da sessão
// de deception; JA4 e Technique vêm do gate (vazio sai como null); Path já é o modelo (/v1/customers/{id});
// IntervalMs é o intervalo desde a requisição anterior da sessão.
type Indicator struct {
	At          time.Time
	Session     string
	JA4         string
	Technique   string
	Path        string
	IntervalMs  int64
	SourceClass SourceClass
	// S-0060: rótulo da família de ferramenta (tabela fechada, nunca o User-Agent), valor mascarado no pedido, e a
	// isca que trouxe o pedido (tipo e se voltou pela mesma sessão). Vazios quando não há.
	Tool       string
	SecretMask bool
	Decoy      string
	DecoySame  *bool
}

// IndicatorSink recebe os indicadores; é o único destino externo da zona, ligado pelo implantador ao coletor.
type IndicatorSink interface{ Emit(Indicator) }

// SinkFunc adapta uma função.
type SinkFunc func(Indicator)

// Emit chama a função.
func (f SinkFunc) Emit(i Indicator) { f(i) }

type jsonLines struct {
	mu sync.Mutex
	w  io.Writer
}

// NewJSONLinesSink escreve um indicador JSON por linha (para um coletor de logs). Erro de escrita é descartado:
// a telemetria nunca derruba a resposta.
func NewJSONLinesSink(w io.Writer) IndicatorSink { return &jsonLines{w: w} }

func orNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (j *jsonLines) Emit(i Indicator) {
	o := schema.NewObject()
	o.Set("at", javaInstant(i.At))
	o.Set("session", i.Session)
	o.Set("ja4", orNull(i.JA4))
	o.Set("technique", orNull(i.Technique))
	o.Set("path", i.Path)
	o.Set("intervalMs", i.IntervalMs)
	o.Set("sourceClass", i.SourceClass.Label())
	if i.Tool != "" { // campos do S-0060 só quando presentes: as linhas antigas ficam iguais
		o.Set("tool", i.Tool)
	}
	if i.SecretMask {
		o.Set("secretMask", true)
	}
	if i.Decoy != "" && i.DecoySame != nil {
		o.Set("decoy", i.Decoy)
		o.Set("decoySame", *i.DecoySame)
	}
	var b bytes.Buffer
	b.WriteString(schema.MustJSON(o))
	b.WriteByte('\n')
	j.mu.Lock()
	defer j.mu.Unlock()
	_, _ = j.w.Write(b.Bytes())
}

type costAcc struct {
	sessions, estTokens, estTokensCtx, heldMillis, mazePages, hidden, blind, dumps, catalogRows int64
}

// CostEnded soma a conta de custo de uma sessão (BK-Z40, BK-Z41). Os totais de tokens são estimativa: o rótulo
// model="linear" ou "context" diz qual fórmula da cost.go.
func (m *Metrics) CostEnded(r CostReport) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cost == nil {
		m.cost = map[string]*costAcc{}
	}
	k := r.Route + "\x00" + r.Class.Label()
	a := m.cost[k]
	if a == nil {
		a = &costAcc{}
		m.cost[k] = a
	}
	a.sessions++
	a.estTokens += r.EstTokens
	a.estTokensCtx += r.EstTokensCtx
	a.heldMillis += r.Held.Milliseconds()
	a.mazePages += int64(r.MazePages)
	a.hidden += int64(r.HiddenFollowed)
	a.blind += int64(r.BlindProbes)
	a.dumps += int64(r.Dumps)
	a.catalogRows += int64(r.CatalogRows)
}

func (m *Metrics) costPrometheus(b *strings.Builder) {
	for _, k := range sortedKeys(m.cost) {
		route, class, _ := strings.Cut(k, "\x00")
		l := `{route="` + esc(route) + `",source_class="` + class + `"}`
		a := m.cost[k]
		line(b, "possessio_deceive_attack_cost_sessions_total", l, float64(a.sessions))
		line(b, "possessio_deceive_attack_cost_tokens_estimate_total", l[:len(l)-1]+`,model="linear"}`, float64(a.estTokens))
		line(b, "possessio_deceive_attack_cost_tokens_estimate_total", l[:len(l)-1]+`,model="context"}`, float64(a.estTokensCtx))
		line(b, "possessio_deceive_attack_cost_held_seconds_total", l, float64(a.heldMillis)/1000.0)
		line(b, "possessio_deceive_maze_pages_total", l, float64(a.mazePages))
		line(b, "possessio_deceive_maze_hidden_links_followed_total", l, float64(a.hidden))
		line(b, "possessio_deceive_blind_probes_total", l, float64(a.blind))
		line(b, "possessio_deceive_dumps_total", l, float64(a.dumps))
		line(b, "possessio_deceive_catalog_rows_total", l, float64(a.catalogRows))
	}
}
