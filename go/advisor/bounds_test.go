// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"strings"
	"testing"
)

// Números dos logs e do esquema só viram int dentro do intervalo: um status ou rank enorme não estoura nem vira
// outro valor em plataforma de 32 bits.
func TestNumbersFromLogsStayInRange(t *testing.T) {
	for _, c := range []struct {
		v    any
		want int
		ok   bool
	}{{int64(0), 0, true}, {int64(200), 200, true}, {int64(999), 999, true}, {int64(1000), 0, false}, {int64(-1), 0, false}, {1e12, 0, false}, {float64(404), 404, true}, {"502", 502, true}, {"1e12", 0, false}, {true, 0, false}} {
		if got, ok := httpCode(c.v); got != c.want || ok != c.ok {
			t.Errorf("httpCode(%v) = %d %v", c.v, got, ok)
		}
	}
	if gi(map[string]any{"n": int64(1) << 40}, "n") != 0 || gi(map[string]any{"n": -(int64(1) << 40)}, "n") != 0 ||
		gi(map[string]any{"n": int64(7)}, "n") != 7 {
		t.Error("gi fora do intervalo de int32")
	}
	routes, err := ReadGateRoutes(strings.NewReader(`{"rid":"a","htm":"GET","route":"/x","status":200}` + "\n" +
		`{"rid":"b","htm":"GET","route":"/y","status":4294967496}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := routes["a"]; !ok || r.status != 200 {
		t.Errorf("a: %+v %v", r, ok)
	}
	if _, ok := routes["b"]; ok {
		t.Error("status fora do intervalo aceito")
	}
	acc, err := ReadAccess(strings.NewReader(`{"request_id":"r","code":4294967496}` + "\n"))
	if err != nil || acc["r"].code != 0 {
		t.Errorf("code fora do intervalo: %+v %v", acc["r"], err)
	}
}
