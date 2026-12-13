// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package dbmaint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fake struct {
	rows   []time.Time
	failAt int
	calls  int
}

func (f *fake) DeleteObservationsBefore(_ context.Context, before time.Time, limit int) (int64, error) {
	f.calls++
	if f.failAt > 0 && f.calls == f.failAt {
		return 0, errors.New("lock timeout")
	}
	var keep []time.Time
	var n int64
	for _, r := range f.rows {
		if r.Before(before) && n < int64(limit) {
			n++
			continue
		}
		keep = append(keep, r)
	}
	f.rows = keep
	return n, nil
}
func (f *fake) TableSize(_ context.Context, t string) (int64, bool, error) {
	if t == "possessio_crl_numbers" {
		return 0, false, nil
	}
	return int64(len(f.rows)) * 100, true, nil
}
func (f *fake) DatabaseSize(context.Context) (int64, error) { return 1 << 30, nil }

// BK-LG10: old observations go in batches; recent ones and other tables stay.
func TestPurgeInBatches(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	f := &fake{}
	for i := 0; i < 250; i++ {
		f.rows = append(f.rows, now.Add(-time.Duration(i)*24*time.Hour))
	}
	r := Run(context.Background(), f, Policy{ObservationDays: 90, Batch: 40, Pause: -1}, now)
	if r.Error != "" || !r.Complete || r.Removed != 159 || len(f.rows) != 91 || f.calls != 4 {
		t.Fatalf("%+v calls=%d rows=%d", r, f.calls, len(f.rows))
	}
	if _, ok := r.TableBytes["possessio_crl_numbers"]; ok || r.TableBytes["possessio_audit"] == 0 || r.DatabaseBytes != 1<<30 {
		t.Fatalf("%+v", r.TableBytes)
	}
}

// A failing delete is reported and sizes are still measured.
func TestPurgeErrorStillMeasures(t *testing.T) {
	now := time.Now()
	f := &fake{failAt: 1, rows: []time.Time{now.Add(-400 * 24 * time.Hour)}}
	r := Run(context.Background(), f, Policy{Pause: -1}, now)
	if r.Error != "lock timeout" || r.Complete || r.DatabaseBytes == 0 {
		t.Fatalf("%+v", r)
	}
}

func TestPolicyLimits(t *testing.T) {
	for _, d := range []int{-1, 401} {
		if r := Run(context.Background(), &fake{}, Policy{ObservationDays: d}, time.Now()); r.Error == "" {
			t.Errorf("aceitou %d dias", d)
		}
	}
	if redact("postgres://maint:segredo@db:5432/possessio?sslmode=verify-full") != "postgres://db:5432/possessio" {
		t.Fatal(redact("postgres://maint:segredo@db:5432/possessio?sslmode=verify-full"))
	}
}

// BK-LG11: the maintenance role can delete only observations and read only
// their id and time; the chained audit is out of reach.
func TestMaintenanceRoleGrants(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "sql", "maintenance.sql"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	var grants []string
	for _, ln := range strings.Split(s, "\n") {
		if strings.HasPrefix(ln, "GRANT ") {
			grants = append(grants, ln)
		}
	}
	want := []string{
		"GRANT SELECT (id, at) ON possessio_binding_observations TO possessio_maint;",
		"GRANT DELETE ON possessio_binding_observations TO possessio_maint;",
	}
	if strings.Join(grants, "\n") != strings.Join(want, "\n") {
		t.Fatalf("grants mudaram:\n%s", strings.Join(grants, "\n"))
	}
	if !strings.Contains(s, "REVOKE ALL ON possessio_audit, possessio_devices FROM possessio_maint;") {
		t.Fatal("sem revogação explícita da auditoria")
	}
}
