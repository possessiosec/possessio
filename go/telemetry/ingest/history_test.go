// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"testing"

	"possessiosec.com/possessio/go/telemetry"
)

// BK-T80, BK-DH18: os eventos da história do aparelho chegam ao SIEM com os atributos do catálogo; tipo fora da lista
// e linha hostil são recusados sem eco.
func TestHistoryEvents(t *testing.T) {
	h := &History{}
	rs := must(t)(h.Parse(`{"v":1,"ts":"2026-12-01T10:00:00.000Z","event":"history.freeze","id":"ev-20261201T100000Z-abcdefgh","trigger":"flow_high","subject":"h1.k1.AAAAAAAAAAAAAAAAAAAAAA","session":"h1.k1.BBBBBBBBBBBBBBBBBBBBBB","lines":3,"digest":"ab","hold_until":"2027-03-01T10:00:00.000Z"}`))
	if len(rs) != 1 || rs[0].Type != "history.freeze" || rs[0].Source != "history" || rs[0].Reason != "history.FREEZE" || rs[0].Attrs["lines"] != int64(3) {
		t.Fatalf("%+v", rs)
	}
	san, err := telemetry.NewSanitizer("t1", make([]byte, 32), "h", &telemetry.Drops{})
	if err != nil {
		t.Fatal(err)
	}
	e, ok := san.Clean(rs[0])
	if !ok || len(e.Attrs) != 7 {
		t.Fatalf("sanitizado: %+v", e)
	}
	for _, line := range []string{
		`{"v":1,"ts":"2026-12-01T10:00:00.000Z","event":"history.purge_failed","cause":"disk"}`,
		`{"v":1,"ts":"2026-12-01T10:00:00.000Z","event":"history.source_chain_broken","source":"decision_log","line":7}`,
		`{"v":1,"ts":"2026-12-01T10:00:00.000Z","event":"history.capacity","what":"memory","count":2}`,
		`{"v":1,"ts":"2026-12-01T10:00:00.000Z","event":"history.checkpoint","at_seq":10,"at_hash":"x","key":"hist-1","sig":"y"}`,
		`{"v":1,"ts":"2026-12-01T10:00:00.000Z","event":"history.freeze_capped","trigger":"manual","count":60}`,
	} {
		rs := must(t)(h.Parse(line))
		if len(rs) != 1 {
			t.Fatalf("%s: %+v", line, rs)
		}
		if _, ok := san.Clean(rs[0]); !ok {
			t.Fatalf("%s recusado pelo catálogo", line)
		}
	}
	if rs := must(t)(h.Parse(`{"v":1,"event":"history.other"}`)); len(rs) != 0 || h.Ignored != 1 {
		t.Fatal("tipo fora da lista aceito")
	}
	if _, err := h.Parse(`{"event":"history.freeze","event":"x"}`); err == nil {
		t.Fatal("chave duplicada aceita")
	}
}
