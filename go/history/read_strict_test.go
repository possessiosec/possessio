// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"errors"
	"fmt"
	"testing"
)

func TestStrictEntryFromLineSilentDefaults(t *testing.T) {
	line := func(fields string) string {
		return fmt.Sprintf(`{"type":"history.request","seq":1,"at":"2026-12-01T10:00:00Z","dev":"synthetic",%s,"prev":"previous","hash":"digest"}`, fields)
	}
	for _, f := range []string{`"divert":"yes"`, `"waf_block":"true"`, `"method":7`, `"decision":["allow"]`, `"ses":5`, `"route":null`, `"unknown_x":1`} {
		e, err := EntryFromLine(line(f))
		if !errors.Is(err, ErrLine) {
			m, _ := parseLine(line(f))
			delete(m, "prev")
			delete(m, "hash")
			delete(m, "type")
			delete(m, "seq")
			t.Errorf("FINDING: %s aceito (Divert=%v WAFSeen=%v Method=%q Decision=%q Ses=%q Route=%q); ValidateFields=%v", f, e.Divert, e.WAFSeen, e.Method, e.Decision, e.Ses, e.Route, ValidateFields(m))
		}
	}
	// "at" que time.Parse aceita mas a gramática da trilha (atRe) não
	if _, err := EntryFromLine(`{"type":"history.request","seq":1,"at":"2026-12-01T10:00:00+03:00","dev":"synthetic","prev":"p","hash":"h"}`); err == nil {
		t.Errorf("FINDING: at com fuso (fora de atRe) aceito")
	}
}

func TestStrictDecisionReaderSilentDefaults(t *testing.T) {
	var d DecisionReader
	for _, l := range []string{
		`{"seq":"5","ts":"not-a-time","status":"200","rid":"r1","htm":"GET","decision":"allow","prev":"g","hash":"h1"}`,
		`{"seq":-3,"ts":"2026-13-45T99:00:00Z","status":700,"rid":"r2","htm":"GET","decision":"allow","prev":"h1","hash":"h2"}`,
	} {
		got, _, err := d.Parse(l)
		if err == nil {
			t.Errorf("FINDING: linha do log de decisão aceita com seq=%d At.IsZero=%v Status=%d (valores ilegíveis viraram zero)", got.Seq, got.At.IsZero(), got.Status)
		}
	}
}
