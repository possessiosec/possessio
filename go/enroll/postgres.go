// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresEnrollmentStore é o cadastro e a auditoria em PostgreSQL (deploy/sql/enroll-write-side.sql), o lado
// de escrita de produção (BK-A30..A34). Run abre uma transação em que registro e auditoria entram juntos no
// COMMIT; fora dela, cada chamada vale sozinha. A auditoria é encadeada por hash sob um lock transacional,
// para duas instâncias nunca gravarem o mesmo prev_hash. Erro de banco vira ErrRegistryUnavailable;
// concorrência otimista ou chave repetida, ErrConflict.
type PostgresEnrollmentStore struct{ pool *pgxpool.Pool }

const (
	// auditLock é "PPAUDIT", só para pg_advisory_xact_lock.
	auditLock  = int64(0x5050_4155_4449_5401)
	pgTimeout  = 5 * time.Second
	devColumns = "device_id, sub, jkt_current, jkt_previous, cert_serial, x5t_s256, spki_s256, attestation, state, created_at, updated_at, attestation_due_at"
)

// NewPostgresEnrollmentStore abre o pool. url é postgres://possessio_enroll@host/db?sslmode=verify-full.
func NewPostgresEnrollmentStore(url string) (*PostgresEnrollmentStore, error) {
	return NewPostgresEnrollmentStoreWithPassword(url, "")
}

// NewPostgresEnrollmentStoreWithPassword é NewPostgresEnrollmentStore com a senha à parte, lida de um arquivo do
// operador (compose.devices.yaml): a senha não entra na URL, que aparece em variável de ambiente. Vazia, vale a da URL.
func NewPostgresEnrollmentStoreWithPassword(url, password string) (*PostgresEnrollmentStore, error) {
	cfg, err := pgConfig(url, password)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		return nil, err
	}
	return &PostgresEnrollmentStore{pool}, nil
}

// pgConfig lê a URL e põe a senha, quando dada, por cima da que a URL trouxer.
func pgConfig(url, password string) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 8
	cfg.ConnConfig.ConnectTimeout = 2 * time.Second
	if password != "" {
		cfg.ConnConfig.Password = password
	}
	return cfg, nil
}

// Close fecha o pool.
func (s *PostgresEnrollmentStore) Close() { s.pool.Close() }

type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// pgView é o cadastro e a auditoria sobre uma conexão (o pool ou uma transação).
type pgView struct {
	q    querier
	pool *pgxpool.Pool // não nil fora de transação: a auditoria abre a sua
}

func ctx5() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), pgTimeout)
}

func pgErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrRegistryUnavailable) {
		return err
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return fmt.Errorf("%w: registro repetido", ErrConflict)
	}
	return fmt.Errorf("%w: %v", ErrRegistryUnavailable, err)
}

func micros(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	m := micros(t)
	return &m
}

// Run implementa Transactions.
func (s *PostgresEnrollmentStore) Run(work func(DeviceRegistry, AuditLog) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return pgErr(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	v := pgView{q: tx}
	if err := work(v, v); err != nil {
		return err
	}
	return pgErr(tx.Commit(ctx))
}

func (s *PostgresEnrollmentStore) view() pgView { return pgView{q: s.pool, pool: s.pool} }

func (s *PostgresEnrollmentStore) ByID(id string) (*RegisteredDevice, error) {
	return s.view().ByID(id)
}
func (s *PostgresEnrollmentStore) ByJKT(jkt string) (*RegisteredDevice, error) {
	return s.view().ByJKT(jkt)
}
func (s *PostgresEnrollmentStore) ByX5t(x string) (*RegisteredDevice, error) {
	return s.view().ByX5t(x)
}
func (s *PostgresEnrollmentStore) BySubject(sub string) ([]RegisteredDevice, error) {
	return s.view().BySubject(sub)
}
func (s *PostgresEnrollmentStore) WithPendingRevocations() ([]RegisteredDevice, error) {
	return s.view().WithPendingRevocations()
}
func (s *PostgresEnrollmentStore) WithPendingAttestation() ([]RegisteredDevice, error) {
	return s.view().WithPendingAttestation()
}
func (s *PostgresEnrollmentStore) KeyUsed(spki string) (bool, error) { return s.view().KeyUsed(spki) }
func (s *PostgresEnrollmentStore) Insert(d RegisteredDevice) error   { return s.view().Insert(d) }
func (s *PostgresEnrollmentStore) Replace(before, after RegisteredDevice) error {
	return s.Run(func(r DeviceRegistry, _ AuditLog) error { return r.Replace(before, after) })
}
func (s *PostgresEnrollmentStore) AppendObservation(o Observation) error {
	return s.view().AppendObservation(o)
}
func (s *PostgresEnrollmentStore) Append(e AuditEntry) error { return s.view().Append(e) }

// Reader é o leitor para o gate e o IdP sobre este cadastro.
func (s *PostgresEnrollmentStore) Reader() RegistryReader { return NewStoreRegistryReader(s, s) }

// ---- leitura ----

const (
	selectDevices = "SELECT " + devColumns + " FROM possessio_devices WHERE "
	orderDevices  = " ORDER BY created_at, device_id"
	qByID         = selectDevices + "device_id = $1" + orderDevices
	qByJKT        = selectDevices + "jkt_current = $1 OR jkt_previous = $1" + orderDevices
	qByX5t        = selectDevices + "x5t_s256 = $1" + orderDevices
	qBySubject    = selectDevices + "sub = $1" + orderDevices
	qPendingRev   = selectDevices + "device_id IN (SELECT device_id FROM possessio_pending_revocations)" + orderDevices
	qPendingAtt   = selectDevices + "state = 'pending_attestation'" + orderDevices
	qInsertDevice = "INSERT INTO possessio_devices (" + devColumns + ") VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)"
)

// devices roda uma das consultas constantes acima; os valores vão por parâmetro.
func (v pgView) devices(query string, args ...any) ([]RegisteredDevice, error) {
	ctx, cancel := ctx5()
	defer cancel()
	rows, err := v.q.Query(ctx, query, args...)
	if err != nil {
		return nil, pgErr(err)
	}
	var out []RegisteredDevice
	for rows.Next() {
		var d RegisteredDevice
		var prev, serial, x5t, spki, att *string
		var state string
		var due *time.Time
		if err := rows.Scan(&d.DeviceID, &d.Subject, &d.CurrentJKT, &prev, &serial, &x5t, &spki, &att, &state, &d.CreatedAt, &d.UpdatedAt, &due); err != nil {
			rows.Close()
			return nil, pgErr(err)
		}
		d.PreviousJKT, d.Serial, d.X5tS256, d.SPKIS256 = deref(prev), deref(serial), deref(x5t), deref(spki)
		d.AttestationLevel, d.State = AttestationLevel(deref(att)), DeviceState(state)
		if d.AttestationLevel == "" {
			d.AttestationLevel = Unattested
		}
		d.CreatedAt, d.UpdatedAt = d.CreatedAt.UTC(), d.UpdatedAt.UTC()
		if due != nil {
			d.AttestationDueAt = due.UTC()
		}
		out = append(out, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, pgErr(err)
	}
	for i := range out {
		p, err := v.pending(out[i].DeviceID)
		if err != nil {
			return nil, err
		}
		out[i].PendingRevocations = p
	}
	return out, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (v pgView) pending(id string) ([]PendingRevocation, error) {
	ctx, cancel := ctx5()
	defer cancel()
	rows, err := v.q.Query(ctx, "SELECT serial, due_at, cause FROM possessio_pending_revocations WHERE device_id = $1 ORDER BY due_at, serial", id)
	if err != nil {
		return nil, pgErr(err)
	}
	defer rows.Close()
	var out []PendingRevocation
	for rows.Next() {
		var p PendingRevocation
		var cause string
		if err := rows.Scan(&p.Serial, &p.DueAt, &cause); err != nil {
			return nil, pgErr(err)
		}
		p.DueAt, p.Cause = p.DueAt.UTC(), RevocationCause(cause)
		out = append(out, p)
	}
	return out, pgErr(rows.Err())
}

func one(l []RegisteredDevice, err error) (*RegisteredDevice, error) {
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return &l[0], nil
}

func (v pgView) ByID(id string) (*RegisteredDevice, error) { return one(v.devices(qByID, id)) }
func (v pgView) ByJKT(jkt string) (*RegisteredDevice, error) {
	return one(v.devices(qByJKT, jkt))
}
func (v pgView) ByX5t(x string) (*RegisteredDevice, error) { return one(v.devices(qByX5t, x)) }
func (v pgView) BySubject(sub string) ([]RegisteredDevice, error) {
	return v.devices(qBySubject, sub)
}
func (v pgView) WithPendingRevocations() ([]RegisteredDevice, error) {
	return v.devices(qPendingRev)
}
func (v pgView) WithPendingAttestation() ([]RegisteredDevice, error) {
	return v.devices(qPendingAtt)
}

func (v pgView) KeyUsed(spki string) (bool, error) {
	ctx, cancel := ctx5()
	defer cancel()
	var one int
	err := v.q.QueryRow(ctx, "SELECT 1 FROM possessio_used_keys WHERE spki_s256 = $1", spki).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, pgErr(err)
}

// ---- escrita ----

func (v pgView) jktTaken(jkt, except string) (bool, error) {
	ctx, cancel := ctx5()
	defer cancel()
	var one int
	err := v.q.QueryRow(ctx, "SELECT 1 FROM possessio_devices WHERE (jkt_current = $1 OR jkt_previous = $1) AND device_id IS DISTINCT FROM $2 LIMIT 1",
		jkt, nullable(except)).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, pgErr(err)
}

func (v pgView) Insert(d RegisteredDevice) error {
	if taken, err := v.jktTaken(d.CurrentJKT, ""); err != nil {
		return err
	} else if taken {
		return fmt.Errorf("%w: jkt repetido", ErrConflict)
	}
	ctx, cancel := ctx5()
	defer cancel()
	_, err := v.q.Exec(ctx, qInsertDevice,
		d.DeviceID, d.Subject, d.CurrentJKT, nullable(d.PreviousJKT), d.Serial, d.X5tS256, d.SPKIS256, string(d.AttestationLevel),
		string(d.State), micros(d.CreatedAt), micros(d.UpdatedAt), nullTime(d.AttestationDueAt))
	if err != nil {
		return pgErr(err)
	}
	if err := v.usedKey(d); err != nil {
		return err
	}
	return v.insertPending(d)
}

func (v pgView) usedKey(d RegisteredDevice) error {
	ctx, cancel := ctx5()
	defer cancel()
	_, err := v.q.Exec(ctx, "INSERT INTO possessio_used_keys (spki_s256, device_id, at) VALUES ($1,$2,$3)", d.SPKIS256, d.DeviceID, micros(d.UpdatedAt))
	return pgErr(err)
}

func (v pgView) insertPending(d RegisteredDevice) error {
	for _, p := range d.PendingRevocations {
		ctx, cancel := ctx5()
		_, err := v.q.Exec(ctx, "INSERT INTO possessio_pending_revocations (device_id, serial, due_at, cause) VALUES ($1,$2,$3,$4)",
			d.DeviceID, p.Serial, micros(p.DueAt), string(p.Cause))
		cancel()
		if err != nil {
			return pgErr(err)
		}
	}
	return nil
}

func (v pgView) Replace(before, after RegisteredDevice) error {
	if before.DeviceID != after.DeviceID {
		return fmt.Errorf("%w: device_id diferente", ErrConflict)
	}
	if after.CurrentJKT != before.CurrentJKT {
		if taken, err := v.jktTaken(after.CurrentJKT, after.DeviceID); err != nil {
			return err
		} else if taken {
			return fmt.Errorf("%w: jkt repetido", ErrConflict)
		}
	}
	if after.SPKIS256 != before.SPKIS256 {
		if used, err := v.KeyUsed(after.SPKIS256); err != nil {
			return err
		} else if used {
			return fmt.Errorf("%w: chave repetida", ErrConflict)
		}
	}
	ctx, cancel := ctx5()
	defer cancel()
	// concorrência otimista: só troca se a linha ainda é before
	tag, err := v.q.Exec(ctx, "UPDATE possessio_devices SET sub=$1, jkt_current=$2, jkt_previous=$3, cert_serial=$4, x5t_s256=$5, spki_s256=$6, "+
		"attestation=$7, state=$8, updated_at=$9, attestation_due_at=$10 WHERE device_id=$11 AND state=$12 AND jkt_current=$13 "+
		"AND jkt_previous IS NOT DISTINCT FROM $14 AND cert_serial IS NOT DISTINCT FROM $15 AND updated_at=$16",
		after.Subject, after.CurrentJKT, nullable(after.PreviousJKT), after.Serial, after.X5tS256, after.SPKIS256, string(after.AttestationLevel),
		string(after.State), micros(after.UpdatedAt), nullTime(after.AttestationDueAt), before.DeviceID, string(before.State), before.CurrentJKT,
		nullable(before.PreviousJKT), nullable(before.Serial), micros(before.UpdatedAt))
	if err != nil {
		return pgErr(err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: registro mudou", ErrConflict)
	}
	if after.SPKIS256 != before.SPKIS256 {
		if err := v.usedKey(after); err != nil {
			return err
		}
	}
	if _, err := v.q.Exec(ctx, "DELETE FROM possessio_pending_revocations WHERE device_id = $1", after.DeviceID); err != nil {
		return pgErr(err)
	}
	return v.insertPending(after)
}

func (v pgView) AppendObservation(o Observation) error {
	ctx, cancel := ctx5()
	defer cancel()
	outcome := o.Outcome
	if outcome == "" {
		outcome = "unknown"
	}
	_, err := v.q.Exec(ctx, "INSERT INTO possessio_binding_observations (at, source, device_id, sub, jkt, x5t_s256, route_id, outcome) "+
		"VALUES ($1,$2,$3,$4,$5,$6,$7,$8)", micros(o.At), o.Source, nullable(o.DeviceID), nullable(o.Subject), nullable(o.JKT),
		nullable(o.X5tS256), nullable(o.RouteID), outcome)
	return pgErr(err)
}

// ---- auditoria ----

// Append anexa à cadeia. O instante vai truncado ao microssegundo (a precisão do timestamptz) antes do
// hash, para a conferência posterior refazer o mesmo hash.
func (v pgView) Append(e AuditEntry) error {
	if v.pool != nil {
		return (&PostgresEnrollmentStore{v.pool}).Run(func(_ DeviceRegistry, a AuditLog) error { return a.Append(e) })
	}
	e.At = micros(e.At)
	ctx, cancel := ctx5()
	defer cancel()
	if _, err := v.q.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", auditLock); err != nil {
		return pgErr(err)
	}
	prev := AuditGenesis
	if err := v.q.QueryRow(ctx, "SELECT hash FROM possessio_audit ORDER BY id DESC LIMIT 1").Scan(&prev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return pgErr(err)
	}
	before, after := Canonical(e.Before), Canonical(e.After)
	hash := chainHash(prev, auditLine(e, before, after))
	_, err := v.q.Exec(ctx, "INSERT INTO possessio_audit (at, actor, action, device_id, before, after, request_id, prev_hash, hash) "+
		"VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)", e.At, e.Actor, e.Action, nullable(e.DeviceID), before, after, nullable(e.RequestID), prev, hash)
	return pgErr(err)
}

// VerifyAuditChain confere a cadeia inteira. Devolve o id da primeira linha quebrada, ou 0 se está inteira.
func (s *PostgresEnrollmentStore) VerifyAuditChain() (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rows, err := s.pool.Query(ctx, "SELECT id, at, actor, action, device_id, before, after, request_id, prev_hash, hash FROM possessio_audit ORDER BY id")
	if err != nil {
		return 0, pgErr(err)
	}
	defer rows.Close()
	prev := AuditGenesis
	for rows.Next() {
		var id int64
		var e AuditEntry
		var dev, req *string
		var before, after, prevHash, hash string
		if err := rows.Scan(&id, &e.At, &e.Actor, &e.Action, &dev, &before, &after, &req, &prevHash, &hash); err != nil {
			return 0, pgErr(err)
		}
		e.DeviceID, e.RequestID = deref(dev), deref(req)
		if prevHash != prev || chainHash(prev, auditLine(e, before, after)) != hash {
			return id, nil
		}
		prev = hash
	}
	return 0, pgErr(rows.Err())
}
