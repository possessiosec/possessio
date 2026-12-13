// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Achados da sexta revisão independente: cada teste falha enquanto o achado existir.
package history_test

import (
	"runtime"
	"strconv"

	"os"
	"possessiosec.com/possessio/go/gate"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/history"
)

// R6-H1: as linhas de fonte recusadas são contadas só em Ingestor.Refused, um mapa que nada em produção lê
// (possessio-history não o relata, Store.Counts não o inclui, reportLocked não o emite). "Contado" fica invisível:
// um access log, feed ou log de decisão inteiro ilegível não deixa rastro no SIEM.
func TestRev6SourceRefusedNeverReported(t *testing.T) {
	r := newRig(t, nil)
	for i := 0; i < 5; i++ {
		r.in.Access(`{"request_id":"a-1","code":"200"}`) // tipo errado: recusada
		r.in.Feed(`not json`)
		r.in.Divert(`{"v":1,"rid":"a-1","divert":"yes"}`)
	}
	if r.in.Refused["access"] != 5 {
		t.Fatalf("pré-condição: Refused=%v", r.in.Refused)
	}
	r.clk.t = t0.Add(2 * time.Minute)
	if err := r.store.Purge(); err != nil { // é o Purge que manda history.capacity ao SIEM
		t.Fatal(err)
	}
	ev, _ := os.ReadFile(r.events)
	c := r.store.Counts()
	if c.Refused == 0 && !strings.Contains(string(ev), `"refused"`) && !strings.Contains(string(ev), "access") {
		t.Errorf("FINDING: 15 linhas de fonte recusadas (Refused=%v) não aparecem em Counts (Refused=%d) nem nos eventos: %q",
			r.in.Refused, c.Refused, string(ev))
	}
}

// R6-H2: LatencyCapped e Orphans são contados no Store mas reportLocked não os emite: "a latência acima do teto é
// contada" (BK-DH10) não chega ao SIEM.
func TestRev6LatencyCappedNeverReported(t *testing.T) {
	r := newRig(t, nil)
	for _, l := range decisions(rec("l-1", "dev-l", t0, "")) {
		r.in.Decision(l)
	}
	r.in.Access(`{"request_id":"l-1","code":200,"duration":900000,"source":"192.0.2.50"}`)
	r.store.Flush()
	if r.store.Counts().LatencyCapped != 1 {
		t.Fatalf("pré-condição: LatencyCapped=%d", r.store.Counts().LatencyCapped)
	}
	r.clk.t = t0.Add(2 * time.Minute)
	if err := r.store.Purge(); err != nil {
		t.Fatal(err)
	}
	ev, _ := os.ReadFile(r.events)
	if !strings.Contains(string(ev), "latency") {
		t.Errorf("FINDING: latência cortada contada (LatencyCapped=1) mas nada vai ao SIEM: %q", string(ev))
	}
}

// R6-H3: um blocked[].last ilegível (ou blocked que não é lista) é pulado calado: Known fica true, nada é contado, e
// a janela volta à hora de entrega do coletor ("at"), que é justamente o que a R5-H4 corrigiu. O pedido allow que
// causou o bloqueio (às 10:00, entregue às 10:03) não congela e a perda não deixa rastro.
func TestRev6EgressUnreadableLastSilentlyIgnored(t *testing.T) {
	for name, blocked := range map[string]string{
		"last_garbage": `[{"count":1,"dst":"203.0.113.9","kind":"deny","last":"ontem","port":443,"proto":"tcp","uid":"33"}]`,
		"last_number":  `[{"count":1,"dst":"203.0.113.9","kind":"deny","last":1764583205,"port":443,"proto":"tcp","uid":"33"}]`,
		"not_list":     `{"last":"2026-12-01T10:00:05Z"}`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			for _, l := range decisions(rec("e-9", "dev-e9", t0, "")) {
				r.in.Decision(l)
			}
			r.in.Access(`{"request_id":"e-9","code":200,"source":"192.0.2.51"}`)
			r.store.Flush()
			r.clk.t = t0.Add(3 * time.Minute)
			r.in.Collector(`{"alarm":"egress_blocked","at":"2026-12-01T10:03:00Z","blocked":` + blocked +
				`,"event":"egress_blocked","kind":"event","result":"accepted","sensor":"web-01","seq":9}`)
			hs, _ := r.store.Holds().List()
			if len(hs) == 0 && r.in.Refused["collector"] == 0 {
				t.Errorf("FINDING: blocked[].last ilegível: nada congelou e nada foi contado (Refused=%v)", r.in.Refused)
			}
		})
	}
}

// R6-H4: o gatilho atrasado (WAF bloqueante ou desvio após a junção fechar, aceito por 10 min) congela a sessão
// ATUAL do sujeito, não a sessão do pedido que disparou. Com idle_minutes=5 (permitido) e o aparelho voltando depois
// de 6 min, o pacote de evidência não contém o pedido bloqueado/desviado: a prova some.
func TestRev6LateTriggerFreezesWrongSession(t *testing.T) {
	for name, late := range map[string]func(r *rig){
		"waf_block": func(r *rig) {
			r.in.WAF("2026/12/01 10:07:00 possessio-waf: mode=enforce rule_set=crs-4.25.0")
			r.in.WAF(`2026/12/01 10:07:00 possessio-waf rule=949110 severity=critical disruptive=true tx="s-1" path="/x"`)
		},
		"divert": func(r *rig) { r.in.Divert(`{"v":1,"rid":"s-1","divert":true}`) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(c *history.Config) { c.Idle = 5 * time.Minute })
			for _, l := range decisions(rec("s-1", "dev-s", t0, "")) {
				r.in.Decision(l)
			}
			r.in.Access(`{"request_id":"s-1","code":200,"source":"192.0.2.52"}`)
			r.store.Flush()
			r.clk.t = t0.Add(6 * time.Minute) // nova sessão do mesmo aparelho
			for _, l := range decisions(rec("s-2", "dev-s", r.clk.t, "")) {
				r.in.Decision(l)
			}
			r.in.Access(`{"request_id":"s-2","code":200,"source":"192.0.2.52"}`)
			r.store.Flush()
			r.clk.t = t0.Add(7 * time.Minute)
			late(r) // gatilho de s-1, dentro da janela de 10 min
			hs, _ := r.store.Holds().List()
			if len(hs) == 0 {
				t.Fatalf("nada congelou")
			}
			p, err := r.store.Holds().Get(hs[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			at := t0.UTC().Format(history.TimeLayout)
			found := false
			for _, l := range p.Lines {
				if strings.Contains(l, `"at":"`+at+`"`) {
					found = true
				}
			}
			if !found {
				t.Errorf("FINDING: gatilho atrasado de s-1 congelou outra sessão; o pacote (%d linhas) não contém o pedido das %s",
					len(p.Lines), at)
			}
		})
	}
}

// R6-H5: casamento do WAF que chega depois de a junção fechar devolve true (aceito) mas não é gravado em lugar
// nenhum nem contado: a regra some calada (em monitor nem congela). Linha legítima perdida sem contagem.
func TestRev6LateWAFMatchLostUncounted(t *testing.T) {
	r := newRig(t, nil)
	for _, l := range decisions(rec("w-1", "dev-w", t0, "")) {
		r.in.Decision(l)
	}
	r.in.Access(`{"request_id":"w-1","code":200,"source":"192.0.2.53"}`)
	r.store.Flush()
	r.in.WAF("2026/12/01 10:00:00 possessio-waf: mode=monitor rule_set=crs-4.25.0")
	r.in.WAF(`2026/12/01 10:00:00 possessio-waf rule=942100 severity=critical disruptive=true tx="w-1" path="/x"`)
	r.clk.t = t0.Add(11 * time.Second)
	r.store.Flush()
	c := r.store.Counts()
	if !strings.Contains(r.trailText(), "942100") && r.in.Refused["waf"] == 0 && c.Orphans == 0 && c.Refused == 0 {
		t.Errorf("FINDING: casamento 942100 atrasado aceito e descartado sem gravar nem contar")
	}
}

// R6-H6: memória sem teto. Cada egress_blocked acrescenta a hora a pending.egress de TODA junção aberta na janela
// (s.egress tem teto de 256; pending.egress não tem, e só o último valor é usado). Com 1000 junções abertas e um
// sensor ruidoso (3000 bloqueios na janela de junção), a memória cresce ~ junções x bloqueios.
func TestRev6PendingEgressUnbounded(t *testing.T) {
	r := newRig(t, func(c *history.Config) { c.Join = time.Minute })
	var recs []gate.DecisionRecord
	for i := 0; i < 1000; i++ {
		recs = append(recs, rec("p-"+strconv.Itoa(i), "dev-p"+strconv.Itoa(i), t0, ""))
	}
	for _, l := range decisions(recs...) {
		r.in.Decision(l)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	line := `{"at":"2026-12-01T10:00:00Z","event":"egress_blocked","result":"accepted","sensor":"web-01"}`
	for i := 0; i < 3000; i++ {
		r.in.Collector(line)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	// sem conversão de uint64 para int64 (gosec G115): só cresceu se o depois passou do antes
	if after.HeapAlloc > before.HeapAlloc && after.HeapAlloc-before.HeapAlloc > 20<<20 {
		t.Errorf("FINDING: 3000 bloqueios com 1000 junções abertas retêm %d MiB (pending.egress sem teto)", (after.HeapAlloc-before.HeapAlloc)>>20)
	}
}
