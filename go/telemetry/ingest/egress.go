// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"regexp"
	"strings"

	"possessiosec.com/possessio/go/telemetry"
)

// Egress lê o egress.jsonl do possessio-egress (output-content.md, BK-QC34, BK-T88): um achado por linha, já sem
// valores, com cliente e dono como HMAC. Resultado fora da lista é contado e fica de fora.
type Egress struct {
	Ignored int
	Dropped int // atributos fora do formato que o possessio-egress escreve: ficam de fora (ST-1279)
}

// Formato de cada atributo como o possessio-egress o escreve (BK-QC34): cliente e dono só como HMAC truncado, nomes
// de aplicação e de rota da configuração, tx no alfabeto do safeTx. Qualquer outra coisa pode ser um valor da resposta
// (linha adulterada, versão com defeito) e não vai para o SIEM.
var egressAttrFormat = map[string]*regexp.Regexp{
	"tx":       regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`),
	"app":      regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`),
	"route":    regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`),
	"holder":   regexp.MustCompile(`^[0-9a-f]{24}$`),
	"owner":    regexp.MustCompile(`^[0-9a-f]{24}$`),
	"identity": regexp.MustCompile(`^(verified|unverified|none)$`),
}

// O que passou em observação saiu de fato para o cliente: pesa mais que o que foi bloqueado.
var egressResults = map[string]struct{ outcome, level string }{
	"would_block":               {"monitor_allow", "warning"},
	"blocked":                   {"deny", "warning"},
	"uninspectable":             {"deny", "notice"},
	"uninspectable_would_block": {"monitor_allow", "notice"},
	"quarantine_start":          {"alert", "warning"},
	"quarantined":               {"deny", "notice"},
	"unreadable":                {"alert", "warning"},
}

var egressRelations = map[string]bool{"cross_account": true, "credential_necessity": true, "owner_field": true}

// Parse implementa Parser.
func (g *Egress) Parse(line string) ([]telemetry.Raw, error) {
	m, err := parse(line)
	if err != nil {
		return nil, err
	}
	res, rel := str(m, "outcome"), str(m, "relation")
	spec, ok := egressResults[res]
	if !ok || (rel != "-" && !egressRelations[rel]) {
		g.Ignored++
		return nil, nil
	}
	attrs := map[string]any{"result": res}
	for to, from := range map[string]string{"rid": "tx", "application": "app", "route": "route", "relation": "relation",
		"identity": "identity", "holder": "holder", "owner": "owner"} {
		v := str(m, from)
		if v == "" || v == "-" {
			continue
		}
		if re := egressAttrFormat[from]; re != nil && !re.MatchString(v) {
			g.Dropped++
			continue
		}
		attrs[to] = v
	}
	reason := res
	if rel != "-" {
		reason = rel
	}
	level := spec.level
	// Registro-isca de outro cliente entregue a quem o gate ou o login identificou: não há falso positivo por construção.
	if res == "would_block" && rel == "cross_account" && str(m, "identity") == "verified" {
		level = "alert"
	}
	return []telemetry.Raw{{Source: "egress", Type: "egress.finding", Outcome: spec.outcome, Level: level, At: ts(str(m, "t")),
		Component: "egress", Reason: "egress." + strings.ToUpper(reason), Attrs: attrs}}, nil
}
