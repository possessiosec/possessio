// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package osupdates

import (
	"os"
	"testing"
	"time"
)

// TestRealRoot reads a copy of a real host tree when OSUPDATES_REAL_ROOT points to it (homologation only);
// OSUPDATES_REAL_PENDING is what the distribution's own tool reported on that host.
func TestRealRoot(t *testing.T) {
	root := os.Getenv("OSUPDATES_REAL_ROOT")
	if root == "" {
		t.Skip("OSUPDATES_REAL_ROOT not set")
	}
	r := Check(root, time.Now())
	t.Logf("%+v", r)
	if want := os.Getenv("OSUPDATES_REAL_PENDING"); want != "" && want != itoa(r.Pending) {
		t.Fatalf("pending %d, the host tool says %s", r.Pending, want)
	}
}

func itoa(n int) string {
	if n < 0 {
		return "-" + itoa(-n)
	}
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}
