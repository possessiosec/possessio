// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package telemetry

// BK-T15: a técnica ATT&CK e o CWE de cada evento saem do motivo e do tipo, por uma tabela fixa do componente;
// a fonte não escolhe.

import (
	"strings"
	"testing"
)

func cleaned(t *testing.T, r Raw) Event {
	t.Helper()
	s, _ := newSan(t)
	e, ok := s.Clean(r)
	if !ok {
		t.Fatalf("evento recusado: %+v", r)
	}
	return e
}

func TestReasonGetsTechniqueAndCWE(t *testing.T) {
	for reason, want := range map[string][2]string{
		"proof.REPLAY":          {"T1550.001", "CWE-294"},
		"proof.SIGNATURE":       {"T1550.001", "CWE-345"},
		"binding.JKT_MISMATCH":  {"T1550.001", "CWE-294"},
		"token.EXPIRED":         {"T1550.001", "CWE-287"},
		"device.UNKNOWN_DEVICE": {"T1550.001", "CWE-287"},
		"dbsc.REFRESH_REQUIRED": {"T1550.004", "CWE-294"},
		"dbsc.COOKIE_AMBIGUOUS": {"T1550.004", "CWE-436"},
		"bsig.REPLAY":           {"T1550.004", "CWE-294"},
		"guard.CONTRACT":        {"T1190", "CWE-20"},
	} {
		e := cleaned(t, Raw{Source: "gate", Type: "gate.decision", Outcome: "deny", Reason: reason})
		if e.Attrs["attack"] != want[0] || e.Attrs["cwe"] != want[1] {
			t.Errorf("%s: attack=%v cwe=%v, want %v", reason, e.Attrs["attack"], e.Attrs["cwe"], want)
		}
	}
}

func TestScanAndExecGetTechniqueWithoutCWE(t *testing.T) {
	e := cleaned(t, Raw{Source: "gate", Type: "gate.decision", Outcome: "deny", Reason: "deceive.DIVERT"})
	if e.Attrs["attack"] != "T1595.003" || e.Attrs["cwe"] != nil {
		t.Fatal(e.Attrs)
	}
	e = cleaned(t, Raw{Source: "tetragon", Type: "tetragon.process_exec", Outcome: "alert", Reason: "tetragon.unexpected-exec"})
	if e.Attrs["attack"] != "T1059" {
		t.Fatal(e.Attrs)
	}
}

func TestWAFMatchMapsCRSTagsAndLocalRules(t *testing.T) {
	cases := []struct {
		attrs map[string]any
		cwe   string
	}{
		{map[string]any{"rules": "942100,949110", "tags": "application-multi,attack-sqli,paranoia-level/1"}, "CWE-89"},
		{map[string]any{"rules": "941100", "tags": "attack-xss"}, "CWE-79"},
		{map[string]any{"rules": "932235", "tags": "attack-rce,platform-unix"}, "CWE-78"},
		{map[string]any{"rules": "930120", "tags": "attack-lfi"}, "CWE-22"},
		{map[string]any{"rules": "18043"}, "CWE-78"},
		{map[string]any{"rules": "942100,941100", "tags": "attack-sqli,attack-xss"}, "CWE-79,CWE-89"},
	}
	for _, c := range cases {
		e := cleaned(t, Raw{Source: "waf", Type: "waf.match", Outcome: "deny", Reason: "waf.RULE_MATCH", Attrs: c.attrs})
		if e.Attrs["attack"] != "T1190" || e.Attrs["cwe"] != c.cwe {
			t.Errorf("%v: %v", c.attrs, e.Attrs)
		}
	}
	e := cleaned(t, Raw{Source: "waf", Type: "waf.match", Outcome: "deny", Reason: "waf.RULE_MATCH", Attrs: map[string]any{"rules": "920350", "tags": "attack-protocol-x"}})
	if _, ok := e.Attrs["cwe"]; ok {
		t.Fatalf("unknown tag must not get a CWE: %v", e.Attrs)
	}
}

func TestSourceCannotChooseTechniqueOrCWE(t *testing.T) {
	s, d := newSan(t)
	e, _ := s.Clean(Raw{Source: "gate", Type: "gate.decision", Outcome: "deny", Reason: "token.EXPIRED",
		Attrs: map[string]any{"attack": "T0000", "cwe": "CWE-0"}})
	if e.Attrs["attack"] != "T1550.001" || e.Attrs["cwe"] != "CWE-287" {
		t.Fatal(e.Attrs)
	}
	if d.Snapshot()["gate/field"] != 2 {
		t.Fatalf("the source's own values are drops: %v", d.Snapshot())
	}
	e, _ = s.Clean(Raw{Source: "gate", Type: "gate.decision", Outcome: "allow", Reason: "gate.ALLOW", Attrs: map[string]any{"attack": "T1190"}})
	if _, ok := e.Attrs["attack"]; ok {
		t.Fatal(e.Attrs)
	}
}

func TestTechniqueAndCWEReachTheJSON(t *testing.T) {
	e := cleaned(t, Raw{Source: "gate", Type: "gate.decision", Outcome: "deny", Reason: "proof.REPLAY"})
	j := string(e.JSON())
	if !strings.Contains(j, `"attack":"T1550.001"`) || !strings.Contains(j, `"cwe":"CWE-294"`) {
		t.Fatal(j)
	}
}
