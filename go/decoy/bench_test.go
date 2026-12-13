// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"strings"
	"testing"
)

// BenchmarkInject200KiB is the BK-Y14 budget: the added latency on a 200 KiB page.
func BenchmarkInject200KiB(b *testing.B) {
	doc := []byte(`<html><head><title>x</title></head><body><form method="post"><input name="a"></form>` +
		strings.Repeat(`<div class="row"><span>linha</span><a href="/x">ver</a></div>`, 3300) + `</body></html>`)
	p := testPlan()
	b.SetBytes(int64(len(doc)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if in := Inject(doc, p, Limits{}); in.Reason != "" {
			b.Fatal(in.Reason)
		}
	}
}
