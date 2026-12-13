// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"testing"
)

// Log de decisão: ts/seq ausentes, event com tipo errado e rid ilegível ainda passam pela leitura.
func TestStrictDecisionReaderRemainingDefaults(t *testing.T) {
	for _, l := range []string{
		`{"rid":"r1","htm":"GET","decision":"allow","status":200,"prev":"g","hash":"h1"}`,                                   // sem ts, sem seq
		`{"seq":2,"ts":"2026-12-01T10:00:00Z","rid":"r2","decision":"allow","event":true,"prev":"h1","hash":"h2"}`,          // event bool
		`{"seq":3,"ts":"2026-12-01T10:00:00Z","rid":7,"decision":"allow","prev":"h2","hash":"h3"}`,                          // rid número
		`{"seq":4,"ts":"2026-12-01T10:00:00Z","rid":"r4","decision":["deny"],"htm":5,"mode":false,"prev":"h3","hash":"h4"}`, // tipos errados
		`{"seq":5,"ts":"2026-12-01T10:00:00+03:00","rid":"r5","decision":"allow","prev":"h4","hash":"h5"}`,                  // fuso fora da gramática
	} {
		var d DecisionReader
		got, _, err := d.Parse(l)
		if err == nil {
			t.Errorf("aceita: %.70s -> Seq=%d At.IsZero=%v Event=%v RID=%q Decision=%q", l, got.Seq, got.At.IsZero(), got.Event, got.RID, got.Decision)
		}
	}
}

// Access log do Envoy: código, duração, bytes e peer_cert inválidos viram 0/-1/"" calados.
func TestStrictAccessRemainingDefaults(t *testing.T) {
	for _, l := range []string{
		`{"request_id":"r1","code":"200"}`,
		`{"request_id":"r1","code":9999}`,
		`{"request_id":"r1","code":200,"duration":-5}`,
		`{"request_id":"r1","code":200,"duration":"12"}`,
		`{"request_id":"r1","code":200,"peer_cert":"zz"}`,
		`{"request_id":"r1","code":200,"source":"not-an-ip"}`,
	} {
		a, err := ParseAccess(l)
		if err == nil {
			t.Errorf("aceita: %s -> Code=%d Duration=%d PeerCert=%q", l, a.Code, a.DurationMS, a.PeerCert)
		}
	}
}

// Feed do gate: params de tipo errado somem calados.
func TestStrictFeedRemainingDefaults(t *testing.T) {
	for _, l := range []string{
		`{"v":1,"rid":"r1","path":"/a","params":"x"}`,
		`{"v":1,"rid":"r1","path":"/a","params":[1,2]}`,
	} {
		if f, err := ParseFeed(l); err == nil {
			t.Errorf("aceita: %s -> Params=%v", l, f.Params)
		}
	}
}
