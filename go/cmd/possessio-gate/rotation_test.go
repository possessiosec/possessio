// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"testing"
	"time"
)

// BK-LG02: the decision log and the history feed rotate by default; the
// operator can tune or turn off each limit, and junk is refused.
func TestRotationSettings(t *testing.T) {
	env := map[string]string{}
	look := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	b, a, err := rotation(look, "POSSESSIO_DECISION_LOG")
	if err != nil || b != 64<<20 || a != 24*time.Hour {
		t.Fatalf("padrão %d %v %v", b, a, err)
	}
	env["POSSESSIO_DECISION_LOG_MAX_BYTES"], env["POSSESSIO_DECISION_LOG_MAX_AGE"] = "0", "6h"
	if b, a, err = rotation(look, "POSSESSIO_DECISION_LOG"); err != nil || b != 0 || a != 6*time.Hour {
		t.Fatalf("%d %v %v", b, a, err)
	}
	for _, bad := range [][2]string{{"POSSESSIO_DECISION_LOG_MAX_BYTES", "-1"}, {"POSSESSIO_DECISION_LOG_MAX_BYTES", "x"}, {"POSSESSIO_DECISION_LOG_MAX_AGE", "-1h"}} {
		env = map[string]string{bad[0]: bad[1]}
		if _, _, err := rotation(look, "POSSESSIO_DECISION_LOG"); err == nil {
			t.Errorf("aceitou %v", bad)
		}
	}
}
