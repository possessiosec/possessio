// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Achados da quinta revisão independente: cada teste falha enquanto o achado existir.
package history_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
)

// R5-H1: dropped_before presente mas ilegível (texto, fracionário, negativo, acima de 2^53) recusa a linha e o aviso
// de linhas perdidas vira zero: "não sei quantas linhas perdi" vale como "não perdi nenhuma". Nada vai ao SIEM.
func TestRev5DroppedBeforeUnreadableBecomesZero(t *testing.T) {
	for name, v := range map[string]string{
		"string":   `"5"`,
		"fraction": `5.5`,
		"negative": `-5`,
		"huge":     `9007199254740993`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			l, _ := chained("cfg-hash", `{"v":1,"seq":7,"ts":"2026-12-01T10:00:00Z","rid":"d-1","htm":"POST","route":"r1","mode":"enforce","decision":"allow","status":200,"device_id":"dev-d","dropped_before":`+v)
			r.in.Decision(l)
			ev, _ := os.ReadFile(r.events)
			c := r.store.Counts()
			if c.SourceLinesLost == 0 && !strings.Contains(string(ev), "history.source_lines_lost") {
				t.Errorf("FINDING: dropped_before=%s ilegível: linha recusada (Refused=%v) e a perda some (SourceLinesLost=0, sem evento)",
					v, r.in.Refused)
			}
		})
	}
}

// R5-H2 (regressão): extensões do gate (spi.go) escrevem Kind, Reason e Status sem validação. Uma linha legítima do
// gate com reason fora de reasonRe (ex.: hífen) ou sem decision agora é recusada inteira: perde aparelho, decisão e
// o gatilho flow_high. Na base 799977eb a reason era deixada vazia e a linha (e o gatilho) ficavam.
func TestRev5RegressionExtensionFieldsDropLineAndTrigger(t *testing.T) {
	for name, mod := range map[string]func(*gate.DecisionRecord){
		"reason_with_dash": func(d *gate.DecisionRecord) { d.Reason = "partner.risk-score" },
		"reason_no_dot":    func(d *gate.DecisionRecord) { d.Reason = "custom" },
		"kind_empty":       func(d *gate.DecisionRecord) { d.Decision = "" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			d := rec("x-1", "dev-x", t0, "high")
			mod(&d)
			for _, l := range decisions(d) {
				r.in.Decision(l)
			}
			r.in.Access(`{"request_id":"x-1","code":200,"source":"192.0.2.44"}`)
			r.clk.t = t0.Add(11 * time.Second)
			r.store.Flush()
			hs, _ := r.store.Holds().List()
			es := r.requests()
			if len(hs) == 0 || len(es) != 1 || es[0].Dev == "" {
				t.Errorf("REGRESSION: linha do gate (flow high) recusada: Refused=%v entradas=%d holds=%d", r.in.Refused, len(es), len(hs))
			}
		})
	}
}

// R5-H3: dado atrasado no gatilho egress_block. O bloqueio chega ao coletor antes das linhas do pedido (o log de
// decisão atrasou): a entrada é gravada depois com hora dentro da janela, e nada congela.
func TestRev5EgressBeforeLateDecisionLines(t *testing.T) {
	r := newRig(t, nil)
	r.clk.t = t0.Add(60 * time.Second)
	r.in.Collector(`{"at":"2026-12-01T10:01:00Z","event":"egress_blocked","result":"accepted","sensor":"web-01"}`)
	r.clk.t = t0.Add(62 * time.Second)
	for _, l := range decisions(rec("late-1", "dev-l", t0.Add(50*time.Second), "")) {
		r.in.Decision(l)
	}
	r.in.Access(`{"request_id":"late-1","code":200,"source":"192.0.2.46"}`)
	r.store.Flush()
	if len(r.requests()) != 1 {
		t.Fatalf("entrada não gravada")
	}
	hs, _ := r.store.Holds().List()
	if len(hs) == 0 {
		t.Errorf("FINDING: pedido allow 10 s antes do bloqueio de saída, com linhas atrasadas, não foi congelado")
	}
}

// R5-H4: o possessio-collector escreve "at" com a hora em que ACEITOU o envelope (jsonSink.emit: time.Now()), não a
// hora do bloqueio; o sensor junta os bloqueios em checkEgress e o envelope pode chegar minutos depois. A janela
// [at-2min, at+5s] então não cobre o pedido que causou o bloqueio ("blocked[].last" traz a hora real e é ignorado).
func TestRev5EgressCollectorTimeIsDeliveryTime(t *testing.T) {
	r := newRig(t, nil)
	for _, l := range decisions(rec("e-1", "dev-e", t0, "")) {
		r.in.Decision(l)
	}
	r.in.Access(`{"request_id":"e-1","code":200,"source":"192.0.2.47"}`)
	r.store.Flush()
	r.clk.t = t0.Add(3 * time.Minute)
	r.in.Collector(`{"alarm":"egress_blocked","at":"2026-12-01T10:03:00Z","blocked":[{"count":1,"dst":"203.0.113.9","kind":"deny","last":"2026-12-01T10:00:05Z","port":443,"proto":"tcp","uid":"33"}],"event":"egress_blocked","kind":"event","result":"accepted","sensor":"web-01","seq":9}`)
	hs, _ := r.store.Holds().List()
	if len(hs) == 0 {
		t.Errorf("FINDING: bloqueio às 10:00:05 entregue às 10:03 não congela o pedido allow das 10:00 (holds=0)")
	}
}

// R5-H5: gatilhos que chegam depois de a junção fechar (linha do WAF bloqueante ou desvio atrasados) viram junção
// órfã sem sujeito: o gatilho waf_block/divert some, contado só como órfão.
func TestRev5LateTriggerLinesLost(t *testing.T) {
	for name, late := range map[string]func(r *rig){
		"waf_block": func(r *rig) {
			r.in.WAF("2026/12/01 10:00:00 possessio-waf: mode=enforce rule_set=crs-4.25.0")
			r.in.WAF(`2026/12/01 10:00:00 possessio-waf rule=949110 severity=critical disruptive=true tx="t-1" path="/x"`)
		},
		"divert": func(r *rig) { r.in.Divert(`{"v":1,"rid":"t-1","divert":true}`) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			d := rec("t-1", "dev-t", t0, "")
			for _, l := range decisions(d) {
				r.in.Decision(l)
			}
			r.in.Access(`{"request_id":"t-1","code":200,"source":"192.0.2.48"}`)
			r.store.Flush() // junção completa: sai
			late(r)
			r.clk.t = t0.Add(11 * time.Second)
			r.store.Flush()
			hs, _ := r.store.Holds().List()
			if len(hs) == 0 {
				t.Errorf("FINDING: %s chegou depois da junção e não congelou nada (orphans=%d)", name, r.store.Counts().Orphans)
			}
		})
	}
}

// R5-H6: um egress_blocked aceito cujo "sensor" ou "at" não é lido é só contado como recusado: o gatilho não dispara
// (bloqueio de saída de hora ou sensor desconhecidos vale como "não houve bloqueio").
func TestRev5EgressUnknownFieldsMissTrigger(t *testing.T) {
	for name, line := range map[string]string{
		"sensor_unreadable": `{"at":"2026-12-01T10:00:05Z","event":"egress_blocked","result":"accepted","sensor":"web 01/a"}`,
		"at_missing":        `{"event":"egress_blocked","result":"accepted","sensor":"web-01"}`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			for _, l := range decisions(rec("u-1", "dev-u", t0, "")) {
				r.in.Decision(l)
			}
			r.in.Access(`{"request_id":"u-1","code":200,"source":"192.0.2.49"}`)
			r.store.Flush()
			r.clk.t = t0.Add(5 * time.Second)
			r.in.Collector(line)
			hs, _ := r.store.Holds().List()
			if len(hs) == 0 {
				t.Errorf("FINDING: egress_blocked aceito com campo ilegível não congelou nada (Refused=%v)", r.in.Refused)
			}
		})
	}
}
