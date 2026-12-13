// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"strconv"
	"testing"
)

// A versão do modelo vem por igualdade: 1 e ModelVersion passam com o próprio valor, qualquer outra é recusada.
func TestParseVersionByEquality(t *testing.T) {
	for _, v := range []int64{1, ModelVersion, 0, 3, -1, 1 << 32, 1<<32 + 1, 1<<63 - 1} {
		raw := `{"version":` + strconv.FormatInt(v, 10) + `,"classes":{},"min_support":1}`
		m, err := ParseModel(raw)
		known := v == 1 || v == ModelVersion
		if known && (err != nil || int64(m.Version) != v) {
			t.Fatalf("versão %d: %+v %v", v, m, err)
		}
		if !known && err == nil {
			t.Fatalf("versão %d aceita", v)
		}
	}
}
