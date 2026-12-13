// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package dbmaint keeps the registry database from growing for years
// (S-0055, BK-LG10..LG12). It removes binding observations older than their
// retention, in small batches so it never locks the table the gate writes
// to, and reports the size of each table so growth raises an alarm before
// the disk does. It connects with its own role (possessio_maint), which can
// only read sizes and delete old observations: the chained audit table and
// the device registry are never touched.
package dbmaint

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Tables whose size is reported.
var Tables = []string{
	"possessio_binding_observations",
	"possessio_audit",
	"possessio_devices",
	"possessio_used_keys",
	"possessio_pending_revocations",
	"possessio_crl_numbers",
}

// DB is what the maintenance needs; *pgxpool.Pool satisfies it through Pool.
type DB interface {
	DeleteObservationsBefore(ctx context.Context, before time.Time, limit int) (int64, error)
	TableSize(ctx context.Context, table string) (int64, bool, error)
	DatabaseSize(ctx context.Context) (int64, error)
}

// Report is one maintenance pass.
type Report struct {
	At            time.Time        `json:"at"`
	Removed       int64            `json:"removed"`
	Before        time.Time        `json:"before"`
	Complete      bool             `json:"complete"` // false: stopped by the time budget, continues next pass
	TableBytes    map[string]int64 `json:"table_bytes"`
	DatabaseBytes int64            `json:"database_bytes"`
	Error         string           `json:"error,omitempty"`
}

// Policy of a pass.
type Policy struct {
	ObservationDays int           // default 90, 1..400
	Batch           int           // rows per delete, default 5000
	Budget          time.Duration // time per pass, default 2 min
	Pause           time.Duration // between batches, default 200 ms
}

func (p Policy) defaults() (Policy, error) {
	if p.ObservationDays == 0 {
		p.ObservationDays = 90
	}
	if p.ObservationDays < 1 || p.ObservationDays > 400 {
		return p, errors.New("dbmaint: retenção das observações entre 1 e 400 dias")
	}
	if p.Batch <= 0 {
		p.Batch = 5000
	}
	if p.Budget <= 0 {
		p.Budget = 2 * time.Minute
	}
	if p.Pause < 0 {
		p.Pause = 0
	} else if p.Pause == 0 {
		p.Pause = 200 * time.Millisecond
	}
	return p, nil
}

// Run makes one pass: delete old observations in batches within the time
// budget, then measure. It never returns early on a measuring error; the
// report carries it.
func Run(ctx context.Context, db DB, p Policy, now time.Time) Report {
	r := Report{At: now.UTC(), TableBytes: map[string]int64{}}
	p, err := p.defaults()
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.Before = now.Add(-time.Duration(p.ObservationDays) * 24 * time.Hour).UTC()
	deadline := time.Now().Add(p.Budget)
	for {
		n, err := db.DeleteObservationsBefore(ctx, r.Before, p.Batch)
		r.Removed += n
		if err != nil {
			r.Error = err.Error()
			break
		}
		if n < int64(p.Batch) {
			r.Complete = true
			break
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			r.Error = ctx.Err().Error()
			return r
		case <-time.After(p.Pause):
		}
	}
	for _, t := range Tables {
		n, ok, err := db.TableSize(ctx, t)
		if err != nil {
			if r.Error == "" {
				r.Error = err.Error()
			}
			continue
		}
		if ok {
			r.TableBytes[t] = n
		}
	}
	if n, err := db.DatabaseSize(ctx); err == nil {
		r.DatabaseBytes = n
	} else if r.Error == "" {
		r.Error = err.Error()
	}
	return r
}

// Pool is the real database through pgx.
type Pool struct{ p *pgxpool.Pool }

// Open connects with the maintenance role: two connections at most, short
// timeouts, and a statement timeout so a delete never holds locks long.
func Open(ctx context.Context, dsn string) (*Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("dbmaint: URL do PostgreSQL inválida (%s)", redact(dsn))
	}
	cfg.MaxConns = 2
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "30000"
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "2000"
	cfg.ConnConfig.RuntimeParams["application_name"] = "possessio-ops"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &Pool{pool}, nil
}

// Close closes the pool.
func (p *Pool) Close() { p.p.Close() }

// DeleteObservationsBefore removes at most limit observations older than
// before, oldest first, by primary key (index on at).
func (p *Pool) DeleteObservationsBefore(ctx context.Context, before time.Time, limit int) (int64, error) {
	tag, err := p.p.Exec(ctx, `DELETE FROM possessio_binding_observations WHERE id IN (
  SELECT id FROM possessio_binding_observations WHERE at < $1 ORDER BY at LIMIT $2)`, before, limit)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// TableSize returns the total size of a table with its indexes; ok is false
// when the table does not exist in this database.
func (p *Pool) TableSize(ctx context.Context, table string) (int64, bool, error) {
	var n *int64
	if err := p.p.QueryRow(ctx, "SELECT pg_total_relation_size(to_regclass($1))", table).Scan(&n); err != nil {
		return 0, false, err
	}
	if n == nil {
		return 0, false, nil
	}
	return *n, true, nil
}

// DatabaseSize returns the size of the current database.
func (p *Pool) DatabaseSize(ctx context.Context) (int64, error) {
	var n int64
	err := p.p.QueryRow(ctx, "SELECT pg_database_size(current_database())").Scan(&n)
	return n, err
}

func redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		return "ilegível"
	}
	u.User = nil
	u.RawQuery = ""
	return u.Redacted()
}
