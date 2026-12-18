// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package capacity

import "testing"

func TestUnsupportedDiskProbeReportsMissingProbe(t *testing.T) {
	for _, dir := range []string{"", ".", "missing-directory"} {
		total, free, files, ffree, err := noDiskProbe(dir)
		if err == nil || err.Error() != "capacity: sistema sem sonda" {
			t.Fatalf("noDiskProbe(%q): erro = %v", dir, err)
		}
		if total != 0 || free != 0 || files != 0 || ffree != 0 {
			t.Fatalf("noDiskProbe(%q): medidas indisponíveis devem ser zero", dir)
		}
	}
}

func TestUnsupportedProbeReturnsErrorWithoutHost(t *testing.T) {
	host, err := probeWith(".", noDiskProbe, noMemoryProbe)
	if err == nil || err.Error() != "capacity: sistema sem sonda" {
		t.Fatalf("probeWith: erro = %v", err)
	}
	if host != (Host{}) {
		t.Fatalf("probeWith: host parcial em plataforma sem sonda: %+v", host)
	}
}

// Disco medido e memória sem sonda: o disco já lido não vaza num Host parcial.
func TestProbeWithoutMemoryDropsTheDiskReading(t *testing.T) {
	disk := func(string) (int64, int64, int64, int64, error) { return 100, 50, 10, 5, nil }
	host, err := probeWith(".", disk, noMemoryProbe)
	if err == nil || host != (Host{}) {
		t.Fatalf("probeWith: host=%+v err=%v", host, err)
	}
}
