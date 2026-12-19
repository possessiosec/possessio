// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"strings"
	"testing"
)

func TestParseWAFLine(t *testing.T) {
	line := `[2026-11-29 00:44:02.594][19][critical][wasm] [source/extensions/common/wasm/context.cc:1158] possessio-waf rule=949110 severity=emergency disruptive=true tx="5f1c-req" path="/v1/accounts"`
	m, ok := ParseWAFLine(line)
	if !ok || m.Rule != 949110 || m.TxID != "5f1c-req" || !m.Disruptive || m.Path != "/v1/accounts" {
		t.Fatalf("got %+v %v", m, ok)
	}
	if !m.Blocking() {
		t.Fatalf("949110 is the inbound anomaly decision")
	}
	for _, bad := range []string{
		"",
		"wasm log coraza: Coraza: Warning. SQL Injection",
		`possessio-waf rule=x severity=critical disruptive=true tx="a" path="/"`,
		`possessio-waf rule=1 severity=critical disruptive=maybe tx="a" path="/"`,
		`possessio-waf rule=1 severity=critical disruptive=true tx="" path="/"`,
	} {
		if _, ok := ParseWAFLine(bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestParseAccessLine(t *testing.T) {
	fp := strings.Repeat("AB", 32)
	if c, ok := ParseAccessLine(`{"request_id":"r3","code":200,"flags":"-","upstream":"10.0.0.5:8000","source":"203.0.113.7","peer_cert":"` + fp + `"}`); !ok || c.PeerCert != strings.ToLower(fp) {
		t.Errorf("peer_cert: %+v %v", c, ok)
	}
	if c, ok := ParseAccessLine(`{"request_id":"r4","code":200,"flags":"-","upstream":"10.0.0.5:8000","source":"203.0.113.7","peer_cert":"-"}`); !ok || c.PeerCert != "" {
		t.Errorf("no certificate must read as empty: %+v %v", c, ok)
	}
	a, ok := ParseAccessLine(`{"request_id":"r1","code":200,"flags":"-","upstream":"10.0.0.5:8000","source":"203.0.113.7"}`)
	if !ok || a.RequestID != "r1" || !a.GateAllowed() || a.Source != "203.0.113.7" {
		t.Fatalf("got %+v %v", a, ok)
	}
	d, ok := ParseAccessLine(`{"request_id":"r2","code":403,"flags":"UAEX","upstream":"-","source":"203.0.113.7"}`)
	if !ok || d.GateAllowed() {
		t.Fatalf("UAEX is the gate's refusal: %+v", d)
	}
	w, ok := ParseAccessLine(`{"request_id":"r3","code":403,"flags":"-","upstream":"-","source":"203.0.113.7"}`)
	if !ok || w.GateAllowed() {
		t.Fatalf("a local reply (the WAF) never reached the backend: %+v", w)
	}
	b, ok := ParseAccessLine(`{"request_id":"r4","code":403,"flags":"-","upstream":"10.0.0.5:8000","source":"203.0.113.7"}`)
	if !ok || !b.GateAllowed() {
		t.Fatalf("a 403 from the backend passed the gate: %+v", b)
	}
	for _, bad := range []string{
		`{"request_id":"r1","code":200,"flags":"-","source":"x","request_id":"r9"}`, // duplicate key
		`{"request_id":"","code":200,"flags":"-","source":"x"}`,
		`{"request_id":"r1","code":"200","flags":"-","source":"x"}`,
		`not json`,
	} {
		if _, ok := ParseAccessLine(bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}
