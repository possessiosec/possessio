// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/egress"
	"possessiosec.com/possessio/go/telemetry"
)

func egressLine(t *testing.T, rel, outcome, identity string) string {
	t.Helper()
	b, err := json.Marshal(egress.Event{Time: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC), App: "shop", Route: "conta", Relation: rel,
		Outcome: outcome, Identity: identity, Tx: "req-1", Holder: "0123456789abcdef01234567", Owner: "89abcdef0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// BK-T88, ST-1279: cada resultado que o possessio-egress escreve chega ao SIEM limpo, com gravidade, CWE e só os
// atributos do catálogo. A linha vem do próprio tipo Event: campo renomeado lá quebra aqui.
func TestEgressFindings(t *testing.T) {
	d := &telemetry.Drops{}
	san, err := telemetry.NewSanitizer("t1", make([]byte, 32), "h", d)
	if err != nil {
		t.Fatal(err)
	}
	g := &Egress{}
	for _, c := range []struct {
		rel, outcome, identity, wantOutcome, wantReason, cwe string
		sev                                                  telemetry.Severity
	}{
		{"cross_account", "would_block", "verified", "monitor_allow", "egress.CROSS_ACCOUNT", "CWE-639", telemetry.Alert},
		{"cross_account", "blocked", "verified", "deny", "egress.CROSS_ACCOUNT", "CWE-639", telemetry.Warning},
		{"owner_field", "would_block", "verified", "monitor_allow", "egress.OWNER_FIELD", "CWE-639", telemetry.Warning},
		{"credential_necessity", "would_block", "unverified", "monitor_allow", "egress.CREDENTIAL_NECESSITY", "CWE-306", telemetry.Warning},
		{"-", "uninspectable", "none", "deny", "egress.UNINSPECTABLE", "", telemetry.Notice},
		{"-", "uninspectable_would_block", "none", "monitor_allow", "egress.UNINSPECTABLE_WOULD_BLOCK", "", telemetry.Notice},
		{"-", "quarantine_start", "verified", "alert", "egress.QUARANTINE_START", "", telemetry.Warning},
		{"-", "quarantined", "verified", "deny", "egress.QUARANTINED", "", telemetry.Notice},
		{"-", "unreadable", "none", "alert", "egress.UNREADABLE", "", telemetry.Warning},
	} {
		rs := must(t)(g.Parse(egressLine(t, c.rel, c.outcome, c.identity)))
		if len(rs) != 1 {
			t.Fatalf("%s/%s: %+v", c.rel, c.outcome, rs)
		}
		e, ok := san.Clean(rs[0])
		cwe, _ := e.Attrs["cwe"].(string)
		if !ok || e.Outcome != c.wantOutcome || e.Reason != c.wantReason || e.Severity != c.sev || cwe != c.cwe ||
			e.Attrs["application"] != "shop" || e.Attrs["rid"] != "req-1" || e.Attrs["identity"] != c.identity || e.TS.Hour() != 10 {
			t.Fatalf("%s/%s: %+v", c.rel, c.outcome, e)
		}
	}
	if s := d.Snapshot(); len(s) != 0 {
		t.Fatalf("descartes: %v", s)
	}
	for _, l := range []string{egressLine(t, "outra", "blocked", "none"), egressLine(t, "-", "outro", "none"), `{}`} {
		if rs := must(t)(g.Parse(l)); len(rs) != 0 {
			t.Fatalf("fora da lista aceito: %s", l)
		}
	}
	if g.Ignored != 3 {
		t.Fatalf("ignorados = %d", g.Ignored)
	}
	if _, err := g.Parse(strings.Replace(egressLine(t, "-", "blocked", "none"), `"route"`, `"outcome":"x","route"`, 1)); err == nil {
		t.Fatal("chave duplicada aceita")
	}
}
