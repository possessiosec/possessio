// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"strings"

	"possessiosec.com/possessio/go/telemetry"
)

// History lê o arquivo de eventos do possessio-history (device-history.md §6, BK-T80): uma linha JSON por evento,
// {"v":1,"ts":…,"event":"history.<tipo>",…}. Só os tipos do catálogo; os atributos passam pela lista do catálogo no
// Sanitizer. Os sujeitos já chegam como pseudônimo h1 (com a chave da história, não a da telemetria).
type History struct{ Ignored int }

var historyTypes = map[string]struct{ outcome, level string }{
	"history.freeze":              {"alert", "notice"},
	"history.freeze_capped":       {"alert", "warning"},
	"history.checkpoint":          {"info", "info"},
	"history.capacity":            {"alert", "warning"},
	"history.purge_failed":        {"alert", "alert"},
	"history.source_chain_broken": {"alert", "alert"},
}

// Parse implementa Parser.
func (h *History) Parse(line string) ([]telemetry.Raw, error) {
	m, err := parse(line)
	if err != nil {
		return nil, err
	}
	ev := str(m, "event")
	spec, ok := historyTypes[ev]
	if !ok {
		h.Ignored++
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
	return []telemetry.Raw{{Source: "history", Type: ev, Outcome: spec.outcome, Level: spec.level, At: ts(str(m, "ts")), Component: "history",
		Reason: "history." + strings.ToUpper(strings.TrimPrefix(ev, "history.")), Attrs: attrs}}, nil
}
