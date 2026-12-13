// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"strings"

	"possessiosec.com/possessio/go/telemetry/ingest"
)

// Ingestor leva as linhas de cada fonte ao Store (§2). Cada fonte tem o próprio estado (cadeia do log de decisão,
// modo do WAF). Linha recusada é contada, nunca ecoada (BK-DH10).
type Ingestor struct {
	Store   *Store
	dec     DecisionReader
	waf     ingest.WAF
	Refused map[string]int
}

// NewIngestor começa a leitura do log de decisão a partir de genesis (o hash da configuração do gate; "" = a
// primeira linha vista).
func NewIngestor(s *Store, genesis string) *Ingestor {
	return &Ingestor{Store: s, dec: DecisionReader{Genesis: genesis}, Refused: map[string]int{}}
}

// refuse conta a linha recusada no mapa e no Store (que a relata ao SIEM).
func (in *Ingestor) refuse(src string) {
	in.Refused[src]++
	in.Store.SourceRefused(src)
}

// Decision lê uma linha do log de decisão.
func (in *Ingestor) Decision(line string) {
	d, broken, err := in.dec.Parse(line)
	if err != nil {
		in.refuse("decision_log")
		if broken {
			in.Store.ChainBroken(in.dec.Line())
		}
		in.Store.LinesLost(d.DroppedBefore, in.dec.Line())
		return
	}
	in.Store.AddDecision(d, broken, in.dec.Line())
}

// Feed lê uma linha do feed de histórico do gate.
func (in *Ingestor) Feed(line string) {
	f, err := ParseFeed(line)
	if err != nil {
		in.refuse("gate_feed")
		return
	}
	in.Store.AddFeed(f)
}

// WAF lê uma linha do log do possessio-waf (casamentos e linhas de modo), com o parser da telemetria.
func (in *Ingestor) WAF(line string) {
	ignored := in.waf.Ignored
	raws, err := in.waf.Parse(line)
	if err != nil || in.waf.Ignored != ignored {
		in.refuse("waf") // linha de outra gramática também é contada; a linha de modo não
		return
	}
	for _, r := range raws {
		if r.Type != "waf.match" {
			continue
		}
		tx, ok1 := r.Attrs["tx"].(string)
		rule, ok2 := r.Attrs["rules"].(string)
		block, ok3 := r.Attrs["blocking"].(bool)
		mode, _ := r.Attrs["engine"].(string) // sem modo configurado o parser não escreve engine
		if !ok1 || !ok2 || !ok3 || !in.Store.AddWAF(tx, rule, mode, block) {
			in.refuse("waf")
		}
	}
}

// Access lê uma linha do access log do Envoy.
func (in *Ingestor) Access(line string) {
	a, err := ParseAccess(line)
	if err != nil {
		in.refuse("access")
		return
	}
	in.Store.AddAccess(a)
}

// Divert lê uma linha de evento de desvio.
func (in *Ingestor) Divert(line string) {
	rid, err := ParseDivert(line)
	if err != nil {
		in.refuse("deceive")
		return
	}
	in.Store.AddDivert(rid)
}

// Collector lê uma linha do possessio-collector: só o egress_blocked do sensor interessa (gatilho egress_block).
func (in *Ingestor) Collector(line string) {
	if b, ok := ParseEgressBlocked(line); ok {
		if !b.Known {
			in.refuse("collector") // campo ilegível é contado, e o bloqueio ainda dispara
		}
		in.Store.EgressBlock(b)
	} else if strings.Contains(line, "egress_blocked") {
		in.refuse("collector") // bloqueio de saída ilegível não some calado
	}
}
