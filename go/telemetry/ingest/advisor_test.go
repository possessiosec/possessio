// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"testing"

	"possessiosec.com/possessio/go/telemetry"
)

// BK-LLM40: os eventos do conselheiro chegam ao SIEM com os atributos do catálogo; atributo fora da lista não sai e
// tipo desconhecido é ignorado.
// BK-LLM40, BK-T81
func TestAdvisorEvents(t *testing.T) {
	a := &Advisor{}
	san, err := telemetry.NewSanitizer("t1", make([]byte, 32), "h", &telemetry.Drops{})
	if err != nil {
		t.Fatal(err)
	}
	for line, attrs := range map[string]int{
		`{"v":1,"ts":"2026-12-13T10:00:00.000Z","event":"advisor.call","feature":"routes","cached":false,"tokens_in":120,"tokens_out":40}`: 4,
		`{"v":1,"ts":"2026-12-13T10:00:00.000Z","event":"advisor.call_failed","feature":"vpatch","reason":"provider"}`:                     2,
		`{"v":1,"ts":"2026-12-13T10:00:00.000Z","event":"advisor.draft","feature":"vpatch","validator":"all"}`:                             2,
		`{"v":1,"ts":"2026-12-13T10:00:00.000Z","event":"advisor.draft_rejected","feature":"vpatch","validator":"control_blocked"}`:        2,
		`{"v":1,"ts":"2026-12-13T10:00:00.000Z","event":"advisor.budget","feature":"summary","reason":"exhausted","prompt":"x"}`:           2,
	} {
		rs := must(t)(a.Parse(line))
		if len(rs) != 1 || rs[0].Source != "advisor" {
			t.Fatalf("%s: %+v", line, rs)
		}
		e, ok := san.Clean(rs[0])
		if !ok || len(e.Attrs) != attrs {
			t.Fatalf("%s: sanitizado %+v", line, e)
		}
		if _, leaked := e.Attrs["prompt"]; leaked {
			t.Fatal("atributo fora do catálogo saiu")
		}
	}
	if rs := must(t)(a.Parse(`{"v":1,"event":"advisor.apply"}`)); len(rs) != 0 || a.Ignored != 1 {
		t.Fatal("tipo fora da lista aceito")
	}
}
