// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"math"
	"testing"
)

// asInt32 e asUint32 são a reinterpretação em complemento de dois.
func TestComplementoDeDois(t *testing.T) {
	cases := []struct {
		u uint32
		i int32
	}{
		{0, 0},
		{1, 1},
		{math.MaxInt32, math.MaxInt32},
		{1 << 31, math.MinInt32},
		{1<<31 + 1, math.MinInt32 + 1},
		{math.MaxUint32 - 1, -2},
		{math.MaxUint32, -1},
		{0xcafebabe, -889275714},
	}
	for _, c := range cases {
		if got := asInt32(c.u); got != c.i {
			t.Errorf("asInt32(%#x) = %d, quer %d", c.u, got, c.i)
		}
		if got := asUint32(c.i); got != c.u {
			t.Errorf("asUint32(%d) = %#x, quer %#x", c.i, got, c.u)
		}
	}
}
