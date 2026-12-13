// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history_test

import (
	"strconv"
	"testing"
)

// WAF: linha que não entra inteira conta como recusada, nunca some calada.
func TestStrictWAFRefusalIsCounted(t *testing.T) {
	s := newRig(t, nil).store
	if s.AddWAF("r1", "942100", "bogus", true) {
		t.Error("modo desconhecido aceito")
	}
	if s.AddWAF("r 1", "942100", "", true) {
		t.Error("id ilegível aceito")
	}
	for i := range 16 {
		if !s.AddWAF("r2", strconv.Itoa(942100+i), "", false) {
			t.Fatalf("regra %d recusada", i)
		}
	}
	if s.AddWAF("r2", "949110", "", true) {
		t.Error("17ª regra sumiu calada")
	}
}
