// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bufio"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/server"
)

// Version entra em cada linha do log de decisão.
const Version = "0.2.0-dev"

// DecisionRecord é uma linha do log de decisão (BK-X31, R5): o bastante para explicar uma recusa ao auditor,
// nunca token, proof, sub nem caminho cru (BK-S4). O usuário entra como hash (sub_hash) para correlação.
type DecisionRecord struct {
	At                                         time.Time
	RID, Caller, Method, Route, Mode, Decision string
	Status                                     int
	Reason                                     string
	JKT, DeviceID, X5t, SubHash                string
	ProofAlg                                   string // alg do proof DPoP aceito (S-0064): mede a transição de ES256 para ES384
	ConfigHash                                 string
	FlowLevel, FlowReason                      string  // sinal de caminho em monitor (S-0030); vazio sem sinal
	AgentStatus, Agent, AgentReason            string  // agente assinado (S-0058); vazio sem assinatura de agente
	Contract                                   Finding // contrato da aplicação (BK-G96); vazio sem violação
}

// DecisionLog recebe as decisões. Record nunca bloqueia nem falha a requisição.
type DecisionLog interface {
	Record(r DecisionRecord)
}

func (g *Gate) record(e *eval, d Decision) {
	g.feedHistory(e)
	if g.audit == nil {
		return
	}
	r := DecisionRecord{At: g.clock(), RID: e.req.RequestID, Caller: e.req.Caller, Method: strings.ToUpper(e.req.Method),
		Route: d.RouteID, Mode: d.Mode, Decision: d.Kind, Status: d.Status, Reason: d.Reason, ConfigHash: e.cfg.Hash}
	if e.proof != nil {
		r.JKT = e.proof.JKT
		r.ProofAlg = e.proof.Alg
	}
	if e.device != nil {
		r.DeviceID = e.device.DeviceID
	}
	if e.x5t != nil {
		r.X5t = *e.x5t
	}
	if s := e.sub(); s != nil {
		r.SubHash = server.Sha256B64("possessio-sub:" + *s)
	}
	if d.Flow != nil && d.Flow.Level != "none" {
		r.FlowLevel, r.FlowReason = d.Flow.Level, d.Flow.Reason
	}
	if d.Agent != nil {
		r.AgentStatus, r.Agent, r.AgentReason = d.Agent.Status, d.Agent.Agent, d.Agent.Reason
	}
	r.Contract = e.finding
	g.audit.Record(r)
}

// JSONDecisionLog escreve uma linha JSON por decisão, encadeada por hash: prev é o hash da linha anterior, e
// apagar ou trocar uma linha quebra a cadeia dali em diante (VerifyChain). A escrita roda numa goroutine com fila
// limitada: fila cheia conta em dropped e a contagem sai na próxima linha, para a perda ficar visível no SIEM.
type JSONDecisionLog struct {
	ch      chan logItem
	w       *bufio.Writer
	prev    string
	seq     uint64
	dropped atomic.Uint64
	done    chan struct{}
	once    sync.Once
}

// NewJSONDecisionLog começa a cadeia com prev = genesis (por exemplo, o hash da configuração).
func NewJSONDecisionLog(w io.Writer, queue int, genesis string) *JSONDecisionLog {
	return NewJSONDecisionLogFrom(func() (io.Writer, string) { return w, genesis }, queue)
}

// NewJSONDecisionLogFrom só pede o destino e o elo anterior na goroutine de escrita: open pode esperar o gate que
// está saindo largar o arquivo (BK-OP62). Até lá as linhas ficam na fila, e fila cheia conta em dropped.
func NewJSONDecisionLogFrom(open func() (w io.Writer, genesis string), queue int) *JSONDecisionLog {
	l := &JSONDecisionLog{ch: make(chan logItem, queue), done: make(chan struct{})}
	go func() {
		w, genesis := open()
		l.w, l.prev = bufio.NewWriter(w), genesis
		l.loop()
	}()
	return l
}

// Record enfileira sem bloquear.
func (l *JSONDecisionLog) Record(r DecisionRecord) {
	select {
	case l.ch <- logItem{rec: &r}:
	default:
		l.dropped.Add(1)
	}
}

// Close escreve o que está na fila e para.
func (l *JSONDecisionLog) Close() {
	l.once.Do(func() { close(l.ch) })
	<-l.done
}

func (l *JSONDecisionLog) loop() {
	defer close(l.done)
	for it := range l.ch {
		var line string
		if it.rec != nil {
			line = l.line(*it.rec)
		} else {
			line = l.eventLine(*it.ev)
		}
		// Linha que não foi escrita conta em dropped, como a fila cheia: a perda sai na próxima linha.
		if _, err := l.w.WriteString(line + "\n"); err != nil {
			l.dropped.Add(1)
		}
		if len(l.ch) == 0 {
			if err := l.w.Flush(); err != nil {
				l.dropped.Add(1)
			}
		}
	}
	if err := l.w.Flush(); err != nil {
		l.dropped.Add(1)
	}
}

func field(b *strings.Builder, k, v string) {
	if v == "" {
		return
	}
	b.WriteString(",")
	b.WriteString(server.Quote(k))
	b.WriteString(":")
	b.WriteString(server.Quote(v))
}

func (l *JSONDecisionLog) line(r DecisionRecord) string {
	l.seq++
	var b strings.Builder
	b.WriteString(`{"v":1,"seq":`)
	b.WriteString(strconv.FormatUint(l.seq, 10))
	field(&b, "ts", r.At.UTC().Format(time.RFC3339Nano))
	field(&b, "gate", Version)
	field(&b, "rid", r.RID)
	field(&b, "caller", r.Caller)
	field(&b, "htm", r.Method)
	field(&b, "route", r.Route)
	field(&b, "mode", r.Mode)
	field(&b, "decision", r.Decision)
	b.WriteString(`,"status":`)
	b.WriteString(strconv.Itoa(r.Status))
	field(&b, "reason", r.Reason)
	field(&b, "jkt", r.JKT)
	if r.ProofAlg != "" { // só com proof: as linhas sem proof ficam como eram
		field(&b, "dpop_alg", r.ProofAlg)
	}
	field(&b, "device_id", r.DeviceID)
	field(&b, "x5t#S256", r.X5t)
	field(&b, "sub_hash", r.SubHash)
	field(&b, "config", r.ConfigHash)
	if r.FlowLevel != "" { // só aparece quando há sinal: as linhas sem sinal ficam como eram
		field(&b, "flow_level", r.FlowLevel)
		field(&b, "flow_reason", r.FlowReason)
	}
	if r.AgentStatus != "" { // idem: só com assinatura de agente
		field(&b, "agent_status", r.AgentStatus)
		field(&b, "agent", r.Agent)
		if r.AgentReason != "" {
			field(&b, "agent_reason", r.AgentReason)
		}
	}
	if r.Contract.Action != "" { // idem: só com violação de contrato
		field(&b, "contract_action", r.Contract.Action)
		field(&b, "contract_type", r.Contract.Type)
		field(&b, "contract_field", r.Contract.Field)
	}
	if n := l.dropped.Swap(0); n > 0 {
		b.WriteString(`,"dropped_before":`)
		b.WriteString(strconv.FormatUint(n, 10))
	}
	field(&b, "prev", l.prev)
	body := b.String()
	h := chain(l.prev, body)
	l.prev = h
	return body + `,"hash":` + server.Quote(h) + "}"
}

// Event é um evento do processo que não é decisão (BK-R15: bundle do sync aplicado, recusado ou vencido). Vai para
// a mesma cadeia do log de decisão, que o coletor do SIEM já lê. Fields nunca leva token, proof nem chave privada.
type Event struct {
	At     time.Time
	Kind   string
	Fields map[string]string
}

type logItem struct {
	rec *DecisionRecord
	ev  *Event
}

// Event enfileira um evento sem bloquear; fila cheia conta em dropped, como uma decisão.
func (l *JSONDecisionLog) Event(e Event) {
	select {
	case l.ch <- logItem{ev: &e}:
	default:
		l.dropped.Add(1)
	}
}

func (l *JSONDecisionLog) eventLine(e Event) string {
	l.seq++
	var b strings.Builder
	b.WriteString(`{"v":1,"seq":`)
	b.WriteString(strconv.FormatUint(l.seq, 10))
	field(&b, "ts", e.At.UTC().Format(time.RFC3339Nano))
	field(&b, "gate", Version)
	field(&b, "event", e.Kind)
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		switch k {
		case "v", "seq", "ts", "gate", "event", "prev", "hash", "dropped_before":
			continue // campos da própria linha não são sobrescritos
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		field(&b, k, e.Fields[k])
	}
	if n := l.dropped.Swap(0); n > 0 {
		b.WriteString(`,"dropped_before":`)
		b.WriteString(strconv.FormatUint(n, 10))
	}
	field(&b, "prev", l.prev)
	body := b.String()
	h := chain(l.prev, body)
	l.prev = h
	return body + `,"hash":` + server.Quote(h) + "}"
}

func chain(prev, body string) string { return audit.Hash(prev, body) }

// VerifyChain confere uma sequência de linhas do log a partir de genesis; devolve o número da primeira linha
// quebrada (1 = primeira) ou 0 se a cadeia está inteira. O verificador é o da trilha de auditoria (BK-T40).
func VerifyChain(genesis string, lines []string) int { return audit.VerifyChain(genesis, lines) }

// Observer tira a observação de vínculo (BK-A33) do caminho quente (R4): fila limitada e uma goroutine que
// grava no cadastro. Fila cheia descarta e conta; telemetria nunca vira disponibilidade.
type Observer struct {
	ch      chan Observation
	sink    Registry
	Dropped atomic.Uint64
}

// NewObserver começa a goroutine de escrita.
func NewObserver(sink Registry, queue int) *Observer {
	o := &Observer{ch: make(chan Observation, queue), sink: sink}
	go func() {
		for ob := range o.ch {
			o.sink.Observe(ob)
		}
	}()
	return o
}

// Offer enfileira sem bloquear.
func (o *Observer) Offer(ob Observation) {
	select {
	case o.ch <- ob:
	default:
		o.Dropped.Add(1)
	}
}

// httpJwks busca o JWKS do IdP com timeout curto: o resolvedor guarda o último conjunto bom (BK-X5).
func httpJwks(uri string) func() (string, error) {
	c := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func() (string, error) {
		resp, err := c.Get(uri)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
		if resp.StatusCode != 200 {
			return "", io.ErrUnexpectedEOF
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return string(b), err
	}
}
