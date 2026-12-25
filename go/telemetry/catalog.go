// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package telemetry

// Kind é o tipo de um atributo declarado.
type Kind int

const (
	// Str é texto curto, checado (BK-T21).
	Str Kind = iota
	// Int é inteiro.
	Int
	// Bool é booleano.
	Bool
	// Path é caminho declarado de contrato: começa com '/', sem query nem fragmento (BK-T72).
	Path
	// PseudoDevice, PseudoKey, PseudoCert, PseudoSubject e PseudoAddr saem como pseudônimo (BK-T22).
	PseudoDevice
	PseudoKey
	PseudoCert
	PseudoSubject
	PseudoAddr
)

func (k Kind) pseudoKind() string {
	switch k {
	case PseudoDevice:
		return "device"
	case PseudoKey:
		return "jkt"
	case PseudoCert:
		return "x5t"
	case PseudoSubject:
		return "sub"
	case PseudoAddr:
		return "addr"
	}
	return ""
}

// TypeSpec declara um tipo de evento (telemetry.md §4).
type TypeSpec struct {
	Source  string
	Default Severity
	Audit   bool
	Attrs   map[string]Kind
}

// Catalog é a tabela do §4. Atributo fora dela nunca sai (BK-T20).
var Catalog = map[string]TypeSpec{
	"gate.decision": {Source: "gate", Default: Notice, Attrs: map[string]Kind{
		"rid": Str, "caller": Str, "method": Str, "route": Str, "mode": Str, "decision": Str, "status": Int, "config": Str,
		"jkt": PseudoKey, "device_id": PseudoDevice, "x5t": PseudoCert, "sub": PseudoSubject,
		// contrato da aplicação (BK-G96): ação, tipo da violação e campo declarado, nunca o valor
		"contract_action": Str, "contract_type": Str, "contract_field": Str}},
	"guard.event": {Source: "guard", Default: Notice, Attrs: map[string]Kind{
		"kind": Str, "application": Str, "release": Str, "subject": Str, "detail": Str, "path": Path}},
	"waf.match": {Source: "waf", Default: Warning, Attrs: map[string]Kind{
		"tx": Str, "rules": Str, "tags": Str, "waf_severity": Int, "interrupted": Bool, "blocking": Bool, "engine": Str,
		"status": Int, "method": Str, "client_ip": PseudoAddr}},
	"waf.mode_change": {Source: "waf", Default: Warning, Audit: true, Attrs: map[string]Kind{"from": Str, "to": Str}},
	"waf.alarm":       {Source: "waf", Default: Alert, Attrs: map[string]Kind{"alarm": Str, "mode": Str}},
	"sensor.bypass_detected": {Source: "sensor", Default: Alert, Audit: true, Attrs: map[string]Kind{
		"sensor": Str, "port": Int, "via": Str, "count": Int, "remote": PseudoAddr}},
	"sensor.alarm":            {Source: "sensor", Default: Warning, Attrs: map[string]Kind{"sensor": Str, "alarm": Str, "from": Str, "to": Str}},
	"sensor.envelope_refused": {Source: "sensor", Default: Warning, Attrs: map[string]Kind{"sensor": Str}},
	"fence.command": {Source: "fence", Default: Notice, Audit: true, Attrs: map[string]Kind{
		"sensor": Str, "action": Str, "result": Str, "port": Int, "plan_hash": Str}},
	"fence.alarm": {Source: "fence", Default: Alert, Audit: true, Attrs: map[string]Kind{"sensor": Str, "alarm": Str, "port": Int}},
	"deceive.mode_change": {Source: "deceive", Default: Notice, Audit: true, Attrs: map[string]Kind{
		"route": Str, "from": Str, "to": Str, "actor": Str, "alarm": Bool}},
	// custo do ataque na zona de engano (S-0036, BK-Z40): uma conta por sessão encerrada, sempre estimativa
	"deceive.attack_cost": {Source: "deceive", Default: Info, Attrs: map[string]Kind{
		"route": Str, "source_class": Str, "stage": Str, "tactics": Str, "requests": Int, "bytes": Int, "held_ms": Int, "dwell_ms": Int,
		"maze_pages": Int, "maze_nodes": Int, "maze_depth": Int, "hidden_followed": Int, "blind_probes": Int, "dumps": Int, "catalog_queries": Int, "catalog_rows": Int,
		"est_tokens": Int, "est_tokens_ctx": Int, "multiplier_x100": Int, "our_cost_ms": Int, "estimate": Bool}},
	"tetragon.process_exec": {Source: "tetragon", Default: Warning, Attrs: map[string]Kind{
		"binary": Str, "namespace": Str, "pod": Str, "node": Str, "container": Str}},
	"tetragon.process_kprobe": {Source: "tetragon", Default: Alert, Audit: true, Attrs: map[string]Kind{
		"policy": Str, "function": Str, "action": Str, "binary": Str, "namespace": Str, "pod": Str, "node": Str, "container": Str,
		"dst_port": Int, "dst_ip": PseudoAddr}},
	"audit.checkpoint": {Source: "audit", Default: Notice, Attrs: map[string]Kind{
		"trail": Str, "at_seq": Int, "at_hash": Str, "key": Str, "sig": Str}},
	"audit.chain_broken": {Source: "audit", Default: Critical, Audit: true, Attrs: map[string]Kind{"trail": Str, "line": Int}},
	"panel.siem_destination_changed": {Source: "panel", Default: Notice, Audit: true, Attrs: map[string]Kind{
		"actor": Str, "destination": Str, "op": Str, "fields": Str, "before": Str, "after": Str, "version": Int}},
	"panel.siem_change_refused": {Source: "panel", Default: Warning, Audit: true, Attrs: map[string]Kind{
		"actor": Str, "destination": Str, "op": Str}},
	"panel.siem_test": {Source: "panel", Default: Info, Audit: true, Attrs: map[string]Kind{
		"actor": Str, "destination": Str, "result": Str}},
	"bundle.sync": {Source: "bundle", Default: Notice, Attrs: map[string]Kind{ // já na cadeia do gate: sem Audit (BK-R15)
		"event": Str, "version": Int, "prev_version": Int, "digest": Str, "diff": Str, "loosening": Bool, "signers": Str,
		"deadline": Str, "loosened": Str}},
	// história do aparelho (S-0043, BK-T80): os sujeitos já vêm como pseudônimo h1 da chave da história
	// Conselheiro de LLM opcional (S-0067, BK-LLM40): chamadas, falhas, rascunhos e orçamento. Nunca leva conteúdo.
	"advisor.call": {Source: "advisor", Default: Info, Attrs: map[string]Kind{
		"feature": Str, "cached": Bool, "tokens_in": Int, "tokens_out": Int}},
	"advisor.call_failed":    {Source: "advisor", Default: Warning, Attrs: map[string]Kind{"feature": Str, "reason": Str}},
	"advisor.draft":          {Source: "advisor", Default: Notice, Attrs: map[string]Kind{"feature": Str, "validator": Str}},
	"advisor.draft_rejected": {Source: "advisor", Default: Notice, Attrs: map[string]Kind{"feature": Str, "validator": Str}},
	"advisor.budget":         {Source: "advisor", Default: Warning, Attrs: map[string]Kind{"feature": Str, "reason": Str}},
	"history.freeze": {Source: "history", Default: Notice, Audit: true, Attrs: map[string]Kind{
		"id": Str, "trigger": Str, "subject": Str, "session": Str, "lines": Int, "digest": Str, "hold_until": Str}},
	"history.freeze_capped":       {Source: "history", Default: Warning, Attrs: map[string]Kind{"trigger": Str, "count": Int}},
	"history.checkpoint":          {Source: "history", Default: Info, Attrs: map[string]Kind{"at_seq": Int, "at_hash": Str, "key": Str, "sig": Str}},
	"history.capacity":            {Source: "history", Default: Warning, Attrs: map[string]Kind{"what": Str, "count": Int}},
	"history.purge_failed":        {Source: "history", Default: Alert, Audit: true, Attrs: map[string]Kind{"cause": Str}},
	"history.source_chain_broken": {Source: "history", Default: Alert, Audit: true, Attrs: map[string]Kind{"source": Str, "line": Int}},
	// guarda de saída (S-0038, BK-T88): cliente e dono já vêm como HMAC da chave dela; nunca o valor visto na resposta
	"egress.finding": {Source: "egress", Default: Warning, Attrs: map[string]Kind{
		"rid": Str, "application": Str, "route": Str, "relation": Str, "result": Str, "identity": Str, "holder": Str, "owner": Str}},
	"telemetry.heartbeat": {Source: "telemetry", Default: Info, Attrs: map[string]Kind{"destinations": Int, "uptime_s": Int}},
	"telemetry.dropped": {Source: "telemetry", Default: Warning, Attrs: map[string]Kind{
		"cause": Str, "count": Int, "destination": Str}},
	"telemetry.plaintext_destination": {Source: "telemetry", Default: Warning, Attrs: map[string]Kind{
		"destination": Str, "transport": Str}},
	"telemetry.ingest_error": {Source: "telemetry", Default: Warning, Attrs: map[string]Kind{"input": Str, "count": Int}},
	"telemetry.test":         {Source: "telemetry", Default: Info, Attrs: map[string]Kind{"destination": Str}},
}
