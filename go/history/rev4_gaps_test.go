// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Achados da quarta revisão independente: cada teste falha se o achado voltar.
package history_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/history"
)

// R4-H1: o aviso do gate de linhas perdidas (dropped_before) some quando a linha que o carrega é recusada por
// qualquer outro motivo: a lacuna do log de decisão não é reportada.
func TestRev4DroppedBeforeLostOnRefusedLine(t *testing.T) {
	r := newRig(t, nil)
	// rota com "/" (o gate aceita qualquer id de rota não vazio) e dropped_before:5
	l, _ := chained("cfg-hash", `{"v":1,"seq":7,"ts":"2026-12-01T10:00:00Z","rid":"d-1","htm":"POST","route":"api/v2","mode":"enforce","decision":"allow","status":200,"device_id":"dev-d","dropped_before":5`)
	r.in.Decision(l)
	ev, _ := os.ReadFile(r.events)
	c := r.store.Counts()
	t.Logf("refused=%v counts=%+v", r.in.Refused, c)
	if c.SourceLinesLost != 5 || !strings.Contains(string(ev), "history.source_lines_lost") {
		t.Errorf("FINDING: dropped_before=5 numa linha recusada sumiu: SourceLinesLost=%d, evento ausente", c.SourceLinesLost)
	}
}

// R4-H2 (regressão): o gate aceita qualquer id de rota e qualquer método; a linha de decisão legítima com rota
// "api/v2" ou método "M-SEARCH" agora é recusada inteira, e a entrada perde decisão, aparelho e conta.
func TestRev4RegressionLegitGateLineRefused(t *testing.T) {
	for name, mod := range map[string]func(*gate.DecisionRecord){
		"route_with_slash": func(d *gate.DecisionRecord) { d.Route = "api/v2" },
		"method_with_dash": func(d *gate.DecisionRecord) { d.Method = "M-SEARCH" },
		"route_over_64":    func(d *gate.DecisionRecord) { d.Route = strings.Repeat("r", 65) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			d := rec("g-1", "dev-g", t0, "")
			d.Decision, d.Status, d.Reason = "deny", 401, "binding.MISMATCH"
			mod(&d)
			for _, l := range decisions(d) {
				r.in.Decision(l)
			}
			r.in.Access(`{"request_id":"g-1","code":401,"source":"192.0.2.44"}`)
			r.clk.t = t0.Add(11 * time.Second)
			r.store.Flush()
			es := r.requests()
			if r.in.Refused["decision_log"] != 0 || len(es) != 1 || es[0].Decision != "deny" || es[0].Dev == "" {
				t.Errorf("REGRESSION: linha legítima do gate recusada (Refused=%v); entrada=%+v", r.in.Refused, es)
			}
		})
	}
}

// R4-H3 (regressão): a linha de modo do possessio-waf (que o parser lê para saber o modo e devolve sem raws) agora
// conta como recusada.
func TestRev4RegressionWAFModeLineCountedRefused(t *testing.T) {
	r := newRig(t, nil)
	r.in.WAF("2026/12/01 10:00:00 possessio-waf: mode=enforce rule_set=crs-4.25.0")
	if r.in.Refused["waf"] != 0 {
		t.Errorf("REGRESSION: linha de modo legítima do WAF contada como recusada: %v", r.in.Refused)
	}
}

// R4-H4: egress_block só olha entradas já gravadas; um pedido allow cuja junção ainda está aberta (o access log só
// chega quando o pedido termina) não é congelado: "ainda não sei" vira "não chegou ao backend".
func TestRev4EgressIgnoresOpenJoins(t *testing.T) {
	r := newRig(t, nil)
	for _, l := range decisions(rec("o-1", "dev-o", t0, "")) {
		r.in.Decision(l)
	}
	r.clk.t = t0.Add(2 * time.Second)
	r.store.Flush() // junção ainda dentro da janela: não sai
	r.in.Collector(`{"at":"2026-12-01T10:00:02Z","result":"accepted","sensor":"web-01","event":"egress_blocked"}`)
	r.clk.t = t0.Add(20 * time.Second)
	r.store.Flush()
	hs, _ := r.store.Holds().List()
	if len(hs) == 0 {
		t.Errorf("FINDING: pedido allow em andamento no momento do bloqueio de saída não foi congelado (holds=%d)", len(hs))
	}
}

// R4-H5: casamento bloqueante do WAF sem modo conhecido (o processo de história começou depois da linha de modo)
// nunca dispara waf_block: modo desconhecido vale como "monitor".
func TestRev4WAFBlockUnknownModeNoFreeze(t *testing.T) {
	r := newRig(t, nil)
	r.in.WAF(`2026/12/01 10:00:00 possessio-waf rule=949110 severity=critical disruptive=true tx="w-1" path="/x"`)
	r.in.Access(`{"request_id":"w-1","code":403,"source":"192.0.2.45"}`)
	r.clk.t = t0.Add(11 * time.Second)
	r.store.Flush()
	es := r.requests()
	hs, _ := r.store.Holds().List()
	t.Logf("entries=%+v", es)
	if len(hs) == 0 {
		t.Errorf("FINDING: bloqueio do WAF com modo desconhecido (access 403) não congelou nada")
	}
}

var _ = history.ErrLine
