// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package envoy

import (
	"testing"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

// Status fora da faixa HTTP nunca estoura para int32 nem vira código arbitrário do Envoy: fica 403 (gosec G115).
func TestDeniedStatusOutOfRangeIs403(t *testing.T) {
	for _, st := range []int{-1, 0, 99, 600, 1<<31 + 401, 1 << 40} {
		got := denied(st, nil, "").GetDeniedResponse().GetStatus().GetCode()
		if got != typev3.StatusCode_Forbidden {
			t.Errorf("status %d: código %v, esperado 403", st, got)
		}
	}
	for st, want := range map[int]typev3.StatusCode{401: typev3.StatusCode_Unauthorized, 503: typev3.StatusCode_ServiceUnavailable, 403: typev3.StatusCode_Forbidden} {
		if got := denied(st, nil, "").GetDeniedResponse().GetStatus().GetCode(); got != want {
			t.Errorf("status %d: código %v, esperado %v", st, got, want)
		}
	}
}
