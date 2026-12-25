// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package telemetry

import (
	"sort"
	"strings"
)

// BK-T15: técnica do MITRE ATT&CK (v20.1) e CWE (5.0) de cada evento, como atributos "attack" e "cwe". Saem de uma
// tabela fixa deste componente, pelo motivo (e, no waf.match, pelas tags do CRS e pelas regras locais); a fonte não
// escolhe, e um "attack" ou "cwe" que ela mande é descarte de campo. Sem entrada na tabela, o evento sai sem eles.
// Os valores seguem spec/suite/attack-cwe-coverage.md.

type attackCWE struct{ attack, cwe string }

// reasonExact vale antes da família.
var reasonExact = map[string]attackCWE{
	"proof.REPLAY":          {"T1550.001", "CWE-294"},
	"proof.JTI":             {"T1550.001", "CWE-294"},
	"dbsc.COOKIE_AMBIGUOUS": {"T1550.004", "CWE-436"},
	"guard.CONTRACT":        {"T1190", "CWE-20"},
	"guard.NOT_FOUND":       {"T1595.003", ""},
	"deceive.DIVERT":        {"T1595.003", ""},
	"challenge.REPLAY":      {"", "CWE-294"},
	// guarda de saída: a resposta levou o dado de outra conta, ou de uma conta a quem não entrou
	"egress.CROSS_ACCOUNT":        {"T1190", "CWE-639"},
	"egress.OWNER_FIELD":          {"T1190", "CWE-639"},
	"egress.CREDENTIAL_NECESSITY": {"T1190", "CWE-306"},
}

// reasonFamily: token roubado usado sem a chave (DPoP, mTLS, aparelho) e cookie roubado usado sem o navegador.
var reasonFamily = map[string]attackCWE{
	"proof":   {"T1550.001", "CWE-345"},
	"binding": {"T1550.001", "CWE-294"},
	"token":   {"T1550.001", "CWE-287"},
	"device":  {"T1550.001", "CWE-287"},
	"dbsc":    {"T1550.004", "CWE-294"},
	"bsig":    {"T1550.004", "CWE-294"},
}

// typeDefault vale para o tipo quando o motivo não tem entrada.
var typeDefault = map[string]attackCWE{
	"tetragon.process_exec": {"T1059", ""},
	"audit.chain_broken":    {"T1070", "CWE-345"},
	"waf.match":             {"T1190", ""},
}

// crsTagCWE são as tags de ataque do OWASP CRS.
var crsTagCWE = map[string]string{
	"attack-sqli":             "CWE-89",
	"attack-xss":              "CWE-79",
	"attack-rce":              "CWE-78",
	"attack-lfi":              "CWE-22",
	"attack-rfi":              "CWE-98",
	"attack-injection-php":    "CWE-94",
	"attack-injection-java":   "CWE-502",
	"attack-session-fixation": "CWE-384",
	"attack-protocol":         "CWE-444",
	"attack-fixation":         "CWE-384",
}

// localRuleCWE são as regras locais do WAF (waf.md).
var localRuleCWE = map[string]string{
	"18043": "CWE-78", // BK-WAF51, encadeamento de comando de shell
	"18040": "CWE-94", // BK-WAF49, VB.NET no caminho
	"18042": "CWE-94",
	"18041": "CWE-22",
	"18021": "CWE-22", // BK-WAF41, nome curto 8.3
}

func classify(e Event) attackCWE {
	if c, ok := reasonExact[e.Reason]; ok {
		return c
	}
	if fam, _, ok := strings.Cut(e.Reason, "."); ok {
		if c, ok := reasonFamily[fam]; ok {
			return c
		}
	}
	c := typeDefault[e.Type]
	if e.Type == "waf.match" {
		set := map[string]bool{}
		if tags, ok := e.Attrs["tags"].(string); ok {
			for _, t := range strings.Split(tags, ",") {
				if w := crsTagCWE[strings.TrimSpace(t)]; w != "" {
					set[w] = true
				}
			}
		}
		if rules, ok := e.Attrs["rules"].(string); ok {
			for _, r := range strings.Split(rules, ",") {
				if w := localRuleCWE[strings.TrimSpace(r)]; w != "" {
					set[w] = true
				}
			}
		}
		ws := make([]string, 0, len(set))
		for w := range set {
			ws = append(ws, w)
		}
		sort.Strings(ws)
		c.cwe = strings.Join(ws, ",")
	}
	return c
}

// enrich põe "attack" e "cwe" no evento limpo; chamado no fim do Clean, depois do filtro de atributos.
func enrich(e *Event) {
	c := classify(*e)
	if c.attack == "" && c.cwe == "" {
		return
	}
	if e.Attrs == nil {
		e.Attrs = map[string]any{}
	}
	if c.attack != "" {
		e.Attrs["attack"] = c.attack
	}
	if c.cwe != "" {
		e.Attrs["cwe"] = c.cwe
	}
}
