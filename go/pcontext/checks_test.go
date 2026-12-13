// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pcontext

import "testing"

// O backend só trata a asserção como conferida quando o gate diz que as checagens passaram (BK-X10).
func TestChecksPassedOnlyWhenTheGateSaysSo(t *testing.T) {
	for name, c := range map[string]struct {
		claims map[string]any
		want   bool
	}{
		"passed":             {map[string]any{"checks": "passed"}, true},
		"failed":             {map[string]any{"checks": "failed"}, false},
		"claim ausente":      {map[string]any{"mode": "monitor"}, false},
		"valor desconhecido": {map[string]any{"checks": "ok"}, false},
		"tipo errado":        {map[string]any{"checks": true}, false},
	} {
		if got := ChecksPassed(c.claims); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
