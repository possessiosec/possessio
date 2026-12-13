// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/gate"
)

// Integração sync × telemetria: os eventos do sync (gate.Event, BK-R15) entram na mesma cadeia de hash do log de
// decisão (BK-T40), a trilha de auditoria confere a cadeia mista e qualquer alteração, remoção ou troca de ordem de
// um evento do sync quebra a cadeia dali em diante.
func mixedChain(t *testing.T) []string {
	t.Helper()
	var buf bytes.Buffer
	l := gate.NewJSONDecisionLog(&buf, 16, "cfg-hash")
	at := time.Unix(1_800_000_000, 0)
	l.Record(gate.DecisionRecord{At: at, RID: "r1", Route: "pix", Mode: "enforce", Decision: "allow", Status: 200})
	l.Event(gate.Event{At: at, Kind: "cpsync.applied", Fields: map[string]string{"version": "7", "prev_version": "6", "signers": "control:k1,local:k2", "loosening": "true"}})
	l.Record(gate.DecisionRecord{At: at, RID: "r2", Route: "pix", Mode: "monitor", Decision: "monitor-allow", Status: 200})
	l.Event(gate.Event{At: at, Kind: "cpsync.refused", Fields: map[string]string{"reason": "rollback.VERSION", "version": "5"}})
	l.Close()
	return strings.Split(strings.TrimSpace(buf.String()), "\n")
}

func parseAll(t *testing.T, lines []string) []string {
	t.Helper()
	g := &GateLog{Genesis: "cfg-hash"}
	var types []string
	for _, ln := range lines {
		rs, err := g.Parse(ln)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			types = append(types, r.Type)
		}
	}
	return types
}

func TestSyncEventsAreInTheAuditChain(t *testing.T) {
	ls := mixedChain(t)
	if audit.VerifyChain("cfg-hash", ls) != 0 || gate.VerifyChain("cfg-hash", ls) != 0 {
		t.Fatalf("cadeia mista não confere:\n%s", strings.Join(ls, "\n"))
	}
	if got := strings.Join(parseAll(t, ls), ","); got != "gate.decision,bundle.sync,gate.decision,bundle.sync" {
		t.Fatalf("tipos: %s", got)
	}
}

func TestTamperedSyncEventBreaksTheChain(t *testing.T) {
	cases := map[string]func([]string) []string{
		"alterado":   func(l []string) []string { l[1] = strings.Replace(l[1], `"version":"7"`, `"version":"9"`, 1); return l },
		"removido":   func(l []string) []string { return append(l[:1:1], l[2:]...) },
		"reordenado": func(l []string) []string { l[1], l[3] = l[3], l[1]; return l },
	}
	for name, mut := range cases {
		ls := mut(mixedChain(t))
		if audit.VerifyChain("cfg-hash", ls) == 0 {
			t.Errorf("%s: cadeia aceitou evento do sync adulterado", name)
		}
		if !strings.Contains(strings.Join(parseAll(t, ls), ","), "audit.chain_broken") {
			t.Errorf("%s: ingestão não alertou audit.chain_broken", name)
		}
	}
}
