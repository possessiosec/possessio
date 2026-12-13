// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package trend

import (
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var d0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func TestDailyAndPersist(t *testing.T) {
	p := filepath.Join(t.TempDir(), "trend.json")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 410; i++ {
		day := d0.Add(time.Duration(i) * 24 * time.Hour)
		s.Add("disk", day, 1000-float64(i))
		s.Add("disk", day.Add(time.Hour), 990-float64(i))
	}
	s.Add("disk", d0, math.NaN())
	if len(s.Series["disk"]) != Keep {
		t.Fatalf("%d dias", len(s.Series["disk"]))
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode())
	}
	s2, err := Open(p)
	if err != nil || len(s2.Series["disk"]) != Keep {
		t.Fatal(err)
	}
	last := s2.Series["disk"][Keep-1]
	if last.Min != 990-409 || last.Max != 1000-409 || last.N != 2 {
		t.Fatalf("%+v", last)
	}
}

// BK-LG20: a disk losing 10 GiB a day with 300 GiB left above the floor
// fills in 30 days.
func TestProjection(t *testing.T) {
	s := &Store{Series: map[string][]Day{}}
	for i := 0; i < 20; i++ {
		s.Add("free", d0.Add(time.Duration(i)*24*time.Hour), float64(500-10*i))
	}
	today := d0.Add(20 * 24 * time.Hour)
	days := s.Last("free", 30, today)
	slope, last, ok := Slope(days, Day.Avg, 7)
	if !ok || math.Abs(slope+10) > 1e-9 || last != 310 {
		t.Fatalf("%v %v %v", slope, last, ok)
	}
	if got := DaysUntil(last, slope, 10, false); math.Abs(got-30) > 1e-9 {
		t.Fatalf("%v dias", got)
	}
	if !math.IsInf(DaysUntil(100, 5, 10, false), 1) {
		t.Fatal("disco crescendo livre projetou fim")
	}
	if _, _, ok := Slope(days[:3], Day.Avg, 7); ok {
		t.Fatal("projetou com poucos dias")
	}
	if Median([]float64{3, 1, 2, 10}) != 2.5 {
		t.Fatal("mediana")
	}
}
