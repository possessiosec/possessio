// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"os"
	"strings"
	"testing"
)

// BK-CO46: an unavailable screen explains itself in both languages.
func TestUnavailableScreensExplain(t *testing.T) {
	raw, err := os.ReadFile("static/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range Screens() {
		if s.Available {
			continue
		}
		for _, k := range []string{"what", "today", "on", "why"} {
			if n := strings.Count(string(raw), "'unavail."+s.ID+"."+k+"':"); n != 2 {
				t.Errorf("unavail.%s.%s: %d languages, want 2", s.ID, k, n)
			}
		}
	}
}
