// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Lacunas achadas na terceira revisão independente: cada teste falha enquanto a lacuna existir.
package history_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/server"
)

// chained monta uma linha do log de decisão com o elo correto a partir de prev; fields começa com "{" e não fecha.
func chained(prev, fields string) (line, hash string) {
	body := fields + `,"prev":` + server.Quote(prev)
	h := audit.Hash(prev, body)
	return body + `,"hash":` + server.Quote(h) + "}", h
}

func hashOf(line string) string {
	k := strings.LastIndex(line, `,"hash":"`)
	return line[k+len(`,"hash":"`) : len(line)-2]
}

// F-H1: uma quebra de cadeia numa linha que a leitura estrita recusa não é contada como quebra (só como "recusada"),
// e a linha seguinte continua a cadeia a partir do hash que a linha forjada declara.
func TestSourceGapChainBreakHiddenBehindRefusal(t *testing.T) {
	for name, forge := range map[string]func(orig string) string{
		// substitui a linha inteira por um objeto mínimo que só repete o hash original: o conteúdo some
		"replace_with_hash_only": func(orig string) string { return `{"hash":"` + hashOf(orig) + `"}` },
		// adultera um valor para fora da faixa: cadeia quebra E linha é recusada
		"tamper_status_out_of_range": func(orig string) string { return strings.Replace(orig, `"status":200`, `"status":999`, 1) },
		// adultera o ts para outra gramática
		"tamper_ts": func(orig string) string { return strings.Replace(orig, `Z"`, `+00:00"`, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			lines := decisions(rec("b-1", "dev-b", t0, ""), rec("b-2", "dev-b", t0, ""), rec("b-3", "dev-b", t0, ""))
			lines[1] = forge(lines[1])
			for _, l := range lines {
				r.in.Decision(l)
			}
			ev, _ := os.ReadFile(r.events)
			if r.store.Counts().ChainBreaks != 1 || !strings.Contains(string(ev), "history.source_chain_broken") {
				t.Errorf("FINDING: linha adulterada %q: ChainBreaks=%d Refused=%v, sem evento source_chain_broken (base 799977eb contava 1)",
					lines[1], r.store.Counts().ChainBreaks, r.in.Refused)
			}
		})
	}
}

// F-H2: valores de outra gramática na linha de decisão (decisão, rota, modo, método, flow_level, hash) viram texto
// vazio na entrada, sem recusa nem contagem.
func TestSourceGapDecisionForeignGrammarBecomesEmpty(t *testing.T) {
	r := newRig(t, nil)
	l, _ := chained("cfg-hash", `{"v":1,"seq":1,"ts":"2026-12-01T10:00:00Z","rid":"g-1","htm":"get-x","route":"rota com espaço","mode":"ENFORCE","decision":"maybe","status":200,"device_id":"dev-g","flow_level":"critical","flow_reason":"flow.x"`)
	r.in.Decision(l)
	if r.in.Refused["decision_log"] == 1 {
		return // recusada e contada: nada some calado
	}
	r.in.Access(`{"request_id":"g-1","code":200,"source":"192.0.2.44"}`)
	r.store.Flush()
	es := r.requests()
	if len(es) != 1 {
		t.Fatalf("%d entradas", len(es))
	}
	e := es[0]
	c := r.store.Counts()
	if e.Decision == "" || e.Route == "" || e.Mode == "" || e.Method == "" || e.FlowLevel == "" {
		if r.in.Refused["decision_log"] == 0 && c.Refused == 0 {
			t.Errorf("FINDING: decisão=%q rota=%q modo=%q método=%q flow=%q gravados vazios sem recusa/contagem (Refused=%v Counts=%+v)",
				e.Decision, e.Route, e.Mode, e.Method, e.FlowLevel, r.in.Refused, c)
		}
	}
}

// F-H3: o gatilho egress_block só congela sujeitos cuja decisão é sabidamente allow/monitor-allow; um pedido cuja
// decisão é desconhecida (linha recusada pela leitura estrita, ou decisão de outra gramática) é tratado como "não
// encaminhado" e não é congelado.
func TestSourceGapEgressBlockSkipsUnknownDecision(t *testing.T) {
	r := newRig(t, nil)
	// decisão de outra gramática para dev-u
	l, _ := chained("cfg-hash", `{"v":1,"seq":1,"ts":"2026-12-01T10:00:00Z","rid":"u-1","htm":"POST","route":"r","mode":"enforce","decision":"allow-v2","status":200,"device_id":"dev-u"`)
	r.in.Decision(l)
	r.in.Access(`{"request_id":"u-1","code":200,"source":"192.0.2.45"}`)
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	r.in.Collector(`{"at":"2026-12-01T10:00:30Z","result":"accepted","sensor":"web-01","event":"egress_blocked"}`)
	hs, _ := r.store.Holds().List()
	if len(hs) == 0 {
		t.Errorf("FINDING: pedido com decisão desconhecida (allow-v2) não foi congelado no egress_block; holds=%+v", hs)
	}
}

// F-H4: dropped_before (o gate avisa que perdeu N linhas de decisão) é ignorado: nenhuma contagem nem evento.
func TestSourceGapDroppedBeforeIgnored(t *testing.T) {
	r := newRig(t, nil)
	l, _ := chained("cfg-hash", `{"v":1,"seq":7,"ts":"2026-12-01T10:00:00Z","rid":"d-1","htm":"POST","route":"r","mode":"enforce","decision":"allow","status":200,"device_id":"dev-d","dropped_before":42`)
	r.in.Decision(l)
	ev, _ := os.ReadFile(r.events)
	c := r.store.Counts()
	if !strings.Contains(string(ev), "42") && c.ChainBreaks == 0 && c.Refused == 0 && r.in.Refused["decision_log"] == 0 {
		t.Errorf("FINDING: dropped_before=42 sumiu: Counts=%+v Refused=%v eventos=%q", c, r.in.Refused, ev)
	}
}

// F-H5: linha do WAF fora da gramática some sem entrar em Refused; linha egress_blocked com hora ilegível também.
func TestSourceGapUncountedDrops(t *testing.T) {
	r := newRig(t, nil)
	r.in.WAF(`2026/12/01 10:00:00 possessio-waf rule=949110 severity=critical disruptive=maybe tx="r-1"`)
	r.in.WAF(`{"rule":949110,"tx":"r-1"}`)
	if r.in.Refused["waf"] == 0 {
		t.Errorf("FINDING: 2 linhas do WAF de outra gramática descartadas sem contagem (Refused=%v)", r.in.Refused)
	}
	before := r.trailText()
	r.in.Collector(`{"at":"ontem","result":"accepted","sensor":"web-01","event":"egress_blocked"}`)
	r.in.Collector(`{"at":"2026-12-01T10:00:30Z","result":"accepted","sensor":"web 01!","event":"egress_blocked"}`)
	if r.trailText() == before && len(r.in.Refused) <= 1 && r.store.Counts().Refused == 0 {
		t.Errorf("FINDING: egress_blocked com hora/sensor ilegível descartado sem contagem (Refused=%v Counts=%+v)", r.in.Refused, r.store.Counts())
	}
}

// F-H6: duração fora da faixa da entrada (0..600000) é aceita na leitura e grampeada calada em 600000.
func TestSourceGapDurationClampedSilently(t *testing.T) {
	r := newRig(t, nil)
	r.in.Access(`{"request_id":"c-1","code":200,"source":"192.0.2.46","duration":9000000000}`)
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	es := r.requests()
	t.Logf("entries=%+v refused=%v", es, r.in.Refused)
	if len(es) == 1 && es[0].LatencyMS == 600000 && r.in.Refused["access"] == 0 && r.store.Counts().LatencyCapped == 0 {
		t.Errorf("FINDING: duration=9e9 virou latency_ms=600000 sem recusa nem marca")
	}
}

// R-H1 (regressão): linha do access log de pedido sem certificado de cliente. O Envoy de referência tem
// require_client_certificate: false; o valor ausente de %DOWNSTREAM_PEER_FINGERPRINT_256% sai como "-" (as
// fixtures do próprio repositório usam "-" para upstream ausente). A linha inteira passou a ser recusada: o
// status, a latência e o IP do pedido somem.
func TestSourceGapRegressionPeerCertDash(t *testing.T) {
	r := newRig(t, nil)
	r.in.Access(`{"request_id":"p-1","code":403,"flags":"","upstream":"-","source":"192.0.2.47","duration":3,"peer_cert":"-"}`)
	// o json_format do Envoy escreve null no pedido sem certificado de cliente: é o caso comum, nunca linha recusada
	if a, err := history.ParseAccess(`{"request_id":"p-2","code":200,"flags":"-","upstream":null,"source":"192.0.2.47","duration":3,"peer_cert":null}`); err != nil || a.PeerCert != "" || a.Source != "192.0.2.47" {
		t.Fatalf("peer_cert null: %+v %v", a, err)
	}
	if r.in.Refused["access"] != 0 {
		t.Errorf("REGRESSION: access log com peer_cert \"-\" recusado inteiro (base aceitava e só ignorava o certificado)")
	}
}

var _ = gate.Version
var _ = history.ErrLine
