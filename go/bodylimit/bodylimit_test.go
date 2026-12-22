// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package bodylimit

import (
	"strings"
	"testing"
)

// BK-UL02: the range is Min..Max, inclusive at both ends; outside it the value is refused with the range in the message.
func TestCheckRange(t *testing.T) {
	for _, n := range []int{Min, Default, 256 << 10, Max} {
		if err := Check(n); err != nil {
			t.Errorf("Check(%d) = %v", n, err)
		}
	}
	for _, n := range []int{-1, 0, Min - 1, Max + 1, 16 << 20} {
		err := Check(n)
		if err == nil || !strings.Contains(err.Error(), "1024..1048576") {
			t.Errorf("Check(%d) = %v, want refusal naming the range", n, err)
		}
	}
}

// Parse takes only plain decimal bytes: no sign, spaces, units, leading zeros, hex or exponent.
func TestParseStrict(t *testing.T) {
	for s, want := range map[string]int{"1024": 1024, "65536": 65536, "262144": 262144, "1048576": 1048576} {
		got, err := Parse(s)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %d, %v; want %d", s, got, err, want)
		}
	}
	for _, s := range []string{"", "0", "01024", "+1024", "-1024", " 1024", "1024 ", "64k", "64KiB", "0x400", "1e6",
		"1023", "1048577", "99999999", "123456789", "1_024", "１０２４"} {
		if n, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) = %d, want refusal", s, n)
		}
	}
}

func TestOrDefault(t *testing.T) {
	if OrDefault(0) != Default || OrDefault(262144) != 262144 {
		t.Fatal("OrDefault")
	}
}

// BK-UL04, ST-1122: the gate's budget grows with the bytes that arrived, never with the limit, and the work it allows
// per received byte above BudgetUnit is never above what a body of Default bytes may spend with budget 1.
func TestBudgetFollowsBytes(t *testing.T) {
	for n, want := range map[int]int{0: 1, Default: 1, BudgetUnit: 1, BudgetUnit + 1: 2, 512 << 10: 2, 512<<10 + 1: 3, Max: 4, Max + 1: 4, 64 << 20: 4} {
		if got := Budget(n); got != want {
			t.Errorf("Budget(%d) = %d, want %d", n, got, want)
		}
	}
	perByteAtDefault := float64(1) / float64(Default)
	for n := BudgetUnit + 1; n <= Max; n += 4093 {
		if got := float64(Budget(n)) / float64(n); got > perByteAtDefault {
			t.Fatalf("Budget(%d)/%d = %g above %g", n, n, got, perByteAtDefault)
		}
	}
}

// BK-UL07: what the console shows. The default limit already lets a text body overrun the WAF; a binary multipart
// body at the ceiling stays inside the WAF's budget.
func TestCostOf(t *testing.T) {
	c := CostOf(0)
	if c.Limit != Default || !c.TextOverWAF || c.BinaryOverWAF || c.GateBudget != 1 || c.WAFTextMs != 320 || c.WAFBinaryMs != 2 {
		t.Errorf("CostOf(default) = %+v", c)
	}
	c = CostOf(WAFTextBudget)
	if c.TextOverWAF {
		t.Errorf("CostOf(%d) = %+v, text fits", WAFTextBudget, c)
	}
	c = CostOf(Max)
	if !c.TextOverWAF || c.BinaryOverWAF || c.GateBudget != 4 || c.WAFBinaryMs != 32 {
		t.Errorf("CostOf(max) = %+v", c)
	}
}

// BK-UL06, ST-1123: streams per connection times the stream window stays at or under 8 MiB, between 8 and 100 streams.
func TestH2Streams(t *testing.T) {
	for limit, want := range map[int]int{Min: 100, Default: 100, Default + 1: 100, 128 << 10: 64, 256 << 10: 32, Max: 8} {
		if got := H2Streams(limit); got != want {
			t.Errorf("H2Streams(%d) = %d, want %d", limit, got, want)
		}
	}
	for limit := Default + 1; limit <= Max; limit += 1021 {
		if s := H2Streams(limit); s*limit > 8<<20 || s < 8 || s > 100 {
			t.Fatalf("H2Streams(%d) = %d", limit, s)
		}
	}
}
