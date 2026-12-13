// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package tier

import (
	"strings"
	"testing"
)

func TestRequired(t *testing.T) {
	cases := []struct {
		goos, release string
		want          string
	}{
		{"linux", "2.6.32-754.35.1.el6.x86_64", LegacyLinux},
		{"linux", "3.1.10", LegacyLinux},
		{"linux", "3.2.0-126-generic", Modern},
		{"linux", "5.15.0-91-generic", Modern},
		{"linux", "2.6.18-419.el5", Unsupported},
		{"windows", "6.1.7601", LegacyWindows}, // 2008 R2
		{"windows", "6.3.9600", LegacyWindows}, // 2012 R2
		{"windows", "10.0.14393", Modern},      // 2016
		{"windows", "10.0.20348", Modern},      // 2022
		{"windows", "6.0.6002", Unsupported},   // 2008
		{"linux", "garbage", Unsupported},
	}
	for _, c := range cases {
		if got := Required(c.goos, c.release); got != c.want {
			t.Errorf("%s %s: got %s want %s", c.goos, c.release, got, c.want)
		}
	}
}

// NT-16 (BK-N12)
func TestNT16BinaryRefusesWrongTier(t *testing.T) {
	if err := Check(Modern, "linux", "2.6.32-754.el6"); err == nil || !strings.Contains(err.Error(), "tier_mismatch") {
		t.Fatalf("modern on 2.6.32: %v", err)
	}
	if err := Check(LegacyLinux, "linux", "5.15.0"); err == nil || !strings.Contains(err.Error(), "tier_mismatch") {
		t.Fatalf("legacy on 5.15: %v", err)
	}
	if err := Check(LegacyLinux, "linux", "2.6.18"); err == nil || !strings.Contains(err.Error(), "unsupported_platform") {
		t.Fatalf("2.6.18: %v", err)
	}
	if err := Check(Modern, "linux", "4.18.0"); err != nil {
		t.Fatal(err)
	}
	if err := Check(LegacyWindows, "windows", "6.3.9600"); err != nil {
		t.Fatal(err)
	}
}
