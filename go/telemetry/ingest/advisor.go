// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"strings"

	"possessiosec.com/possessio/go/telemetry"
)

// Advisor lê o arquivo de eventos do possessio-advisor (llm-advisor.md §7, BK-LLM40): uma linha JSON por evento,
// {"v":1,"ts":…,"event":"advisor.<tipo>","feature":…,…}. Só os tipos do catálogo; os atributos passam pela lista
// do catálogo no Sanitizer. Nenhuma linha leva conteúdo enviado ao provedor.
type Advisor struct{ Ignored int }

var advisorTypes = map[string]struct{ outcome, level string }{
	"advisor.call":           {"info", "info"},
	"advisor.call_failed":    {"alert", "warning"},
	"advisor.draft":          {"info", "notice"},
	"advisor.draft_rejected": {"refused", "notice"},
	"advisor.budget":         {"alert", "warning"},
}

// Parse implementa Parser.
func (a *Advisor) Parse(line string) ([]telemetry.Raw, error) {
	m, err := parse(line)
	if err != nil {
		return nil, err
	}
	ev := str(m, "event")
	spec, ok := advisorTypes[ev]
	if !ok {
		a.Ignored++
		return nil, nil
	}
	attrs := map[string]any{}
	for k, v := range m {
		switch k {
		case "v", "ts", "event":
			continue
		}
		attrs[k] = v
	}
	return []telemetry.Raw{{Source: "advisor", Type: ev, Outcome: spec.outcome, Level: spec.level, At: ts(str(m, "ts")),
		Component: "advisor", Reason: "advisor." + strings.ToUpper(strings.TrimPrefix(ev, "advisor.")), Attrs: attrs}}, nil
}
