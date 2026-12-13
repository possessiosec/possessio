// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package trend keeps one summary per day of a few metrics for up to 400
// days and projects them forward (S-0055, BK-LG20..LG23): when the disk will
// fill at the current pace, whether available memory keeps sinking (a leak
// in a process that runs for months), whether p99 creeps up over weeks, and
// when the database will outgrow its share. A sudden failure is the alarms'
// job; this package catches the slow ones that no single round sees.
package trend

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Keep is how many days are kept.
const Keep = 400

// Day is one day of one metric.
type Day struct {
	Date string  `json:"date"` // YYYY-MM-DD, UTC
	Min  float64 `json:"min"`
	Max  float64 `json:"max"`
	Sum  float64 `json:"sum"`
	N    int     `json:"n"`
}

// Avg is the day's mean.
func (d Day) Avg() float64 {
	if d.N == 0 {
		return 0
	}
	return d.Sum / float64(d.N)
}

// Store holds the series, persisted as one JSON file (mode 0600).
type Store struct {
	path   string
	Series map[string][]Day `json:"series"`
}

// Open loads path or starts empty.
func Open(path string) (*Store, error) {
	s := &Store{path: filepath.Clean(path), Series: map[string][]Day{}}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) > 16<<20 {
		return nil, errors.New("trend: arquivo grande demais")
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("trend: %s ilegível: %w", filepath.Base(s.path), err)
	}
	if s.Series == nil {
		s.Series = map[string][]Day{}
	}
	return s, nil
}

// Add records a value of a metric at t.
func (s *Store) Add(metric string, t time.Time, v float64) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	date := t.UTC().Format("2006-01-02")
	l := s.Series[metric]
	if n := len(l); n > 0 && l[n-1].Date == date {
		d := &l[n-1]
		d.Min, d.Max = math.Min(d.Min, v), math.Max(d.Max, v)
		d.Sum += v
		d.N++
		return
	}
	l = append(l, Day{Date: date, Min: v, Max: v, Sum: v, N: 1})
	if len(l) > Keep {
		l = l[len(l)-Keep:]
	}
	s.Series[metric] = l
}

// Save writes the store atomically.
func (s *Store) Save() error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".trend-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path)
}

// Last returns up to n complete days before today (today is still filling).
func (s *Store) Last(metric string, n int, today time.Time) []Day {
	date := today.UTC().Format("2006-01-02")
	var out []Day
	l := s.Series[metric]
	for i := len(l) - 1; i >= 0 && len(out) < n; i-- {
		if l[i].Date == date {
			continue
		}
		out = append(out, l[i])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out
}

func dayIndex(d string) (float64, bool) {
	t, err := time.Parse("2006-01-02", d)
	if err != nil {
		return 0, false
	}
	return float64(t.Unix()) / 86400, true
}

// Slope fits a line to the days (value per day) with least squares; ok is
// false with fewer than min days.
func Slope(days []Day, value func(Day) float64, min int) (slope, last float64, ok bool) {
	if len(days) < min || len(days) < 2 {
		return 0, 0, false
	}
	var sx, sy, sxx, sxy, n float64
	for _, d := range days {
		x, good := dayIndex(d.Date)
		if !good {
			continue
		}
		y := value(d)
		sx, sy, sxx, sxy, n = sx+x, sy+y, sxx+x*x, sxy+x*y, n+1
	}
	den := n*sxx - sx*sx
	if n < 2 || den == 0 {
		return 0, 0, false
	}
	slope = (n*sxy - sx*sy) / den
	return slope, value(days[len(days)-1]), true
}

// DaysUntil says in how many days a falling value reaches floor at the
// fitted pace (or a rising one reaches a ceiling, with rising true). It is
// +Inf when the trend goes the other way.
func DaysUntil(current, slope, limit float64, rising bool) float64 {
	if rising {
		if slope <= 0 {
			return math.Inf(1)
		}
		return math.Max(0, (limit-current)/slope)
	}
	if slope >= 0 {
		return math.Inf(1)
	}
	return math.Max(0, (current-limit)/-slope)
}

// Median of a slice (copy sorted).
func Median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	c := append([]float64(nil), v...)
	sort.Float64s(c)
	m := len(c) / 2
	if len(c)%2 == 1 {
		return c[m]
	}
	return (c[m-1] + c[m]) / 2
}
