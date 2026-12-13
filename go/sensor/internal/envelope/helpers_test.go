// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package envelope

import (
	"encoding/json"
	"testing"
)

func parseOuter(t *testing.T, w []byte, v interface{}) {
	t.Helper()
	if err := json.Unmarshal(w, v); err != nil {
		t.Fatal(err)
	}
}
