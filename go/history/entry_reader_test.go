// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history_test

import (
	"errors"
	"fmt"
	"testing"

	"possessiosec.com/possessio/go/history"
)

// O contrato de leitura não exige campos opcionais, mas recusa valores
// inválidos em vez de convertê-los para data zero ou para um inteiro truncado.
func TestEntryFromLineReaderContract(t *testing.T) {
	const valid = `"seq":1,"at":"2026-12-01T10:00:00.000Z"`
	line := func(fields string) string {
		return fmt.Sprintf(`{"type":"history.request","dev":"h1.k1.6bKl1w_c0a-troJaK8641Q",%s,"prev":"previous","hash":"digest"}`, fields)
	}
	for _, tc := range []struct{ name, fields string }{
		{"missing time", `"seq":1`},
		{"invalid time", `"seq":1,"at":"invalid"`},
		{"zero time", `"seq":1,"at":"0001-01-01T00:00:00Z"`},
		{"missing sequence", `"at":"2026-12-01T10:00:00Z"`},
		{"invalid sequence", `"seq":0,"at":"2026-12-01T10:00:00Z"`},
		{"invalid status", valid + `,"status":600`},
		{"status wrong type", valid + `,"status":"200"`},
		{"invalid latency", valid + `,"latency_ms":600001`},
		{"negative latency", valid + `,"latency_ms":-1`},
		{"invalid decision sequence", valid + `,"dl_seq":0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := history.EntryFromLine(line(tc.fields)); !errors.Is(err, history.ErrLine) {
				t.Fatalf("erro = %v; esperado ErrLine", err)
			}
		})
	}

	e, err := history.EntryFromLine(line(valid))
	if err != nil || e.At.IsZero() || e.Seq != 1 || e.Status != 0 || e.LatencyMS != -1 || e.DLSeq != 0 {
		t.Fatalf("ausência opcional: entrada = %+v, erro = %v", e, err)
	}
	e, err = history.EntryFromLine(line(valid + `,"status":599,"latency_ms":600000,"dl_seq":1`))
	if err != nil || e.Status != 599 || e.LatencyMS != 600000 || e.DLSeq != 1 {
		t.Fatalf("valores válidos: entrada = %+v, erro = %v", e, err)
	}
}
