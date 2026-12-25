// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build pgint

package enroll

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A matrícula grava em possessio_devices, o gate lê pela visão,
// registro e auditoria entram juntos. Só compila com a tag pgint e, com ela,
// POSSESSIO_TEST_PG_URL é obrigatório (um papel que cria e apaga tabelas):
//
//	POSSESSIO_TEST_PG_URL=postgres://... go test -tags pgint -run TestPostgres ./enroll/

func pgURL(t *testing.T) string {
	u := os.Getenv("POSSESSIO_TEST_PG_URL")
	if u == "" {
		t.Fatal("com a tag pgint, POSSESSIO_TEST_PG_URL é obrigatório")
	}
	return u
}

func pgExec(t *testing.T, url string, sql ...string) {
	t.Helper()
	c, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(context.Background()) }()
	for _, s := range sql {
		if _, err := c.Exec(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
}

func pgScalar(t *testing.T, url, sql string, args ...any) string {
	t.Helper()
	c, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(context.Background()) }()
	var out *string
	if err := c.QueryRow(context.Background(), sql, args...).Scan(&out); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	if out == nil {
		return ""
	}
	return *out
}

func pgStore(t *testing.T) (*PostgresEnrollmentStore, string) {
	url := pgURL(t)
	gate, err := os.ReadFile("../../deploy/sql/gate-read-side.sql")
	if err != nil {
		t.Fatal(err)
	}
	write, err := os.ReadFile("../../deploy/sql/enroll-write-side.sql")
	if err != nil {
		t.Fatal(err)
	}
	pgExec(t, url, "DROP VIEW IF EXISTS possessio_gate_device_keys",
		"DROP TABLE IF EXISTS possessio_pending_revocations, possessio_used_keys, possessio_audit, possessio_devices, possessio_binding_observations",
		string(gate), string(write))
	s, err := NewPostgresEnrollmentStore(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, url
}

func pgService(t *testing.T, h *harness, s *PostgresEnrollmentStore, tx Transactions) *EnrollmentService {
	t.Helper()
	svc, err := NewEnrollmentService(Deps{Config: h.config, Clock: h.clock.Now, Challenges: h.challenges, Attestation: h.attestation,
		InstalledKey: h.installed, Issuer: h.issuer, Registry: s, Audit: s, Notifier: h.notifier, Tx: tx})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func gateView(t *testing.T, url, jkt string) string {
	return pgScalar(t, url, "SELECT device_id || ':' || sub || ':' || state FROM possessio_gate_device_keys WHERE jkt = $1", jkt)
}

func TestPostgresEnrollmentReachesTheGateReadSide(t *testing.T) {
	h := newHarness()
	store, url := pgStore(t)
	r := enrollNew(t, pgService(t, h, store, store), caller("u1", "J1"), p256())
	if gateView(t, url, "J1") != r.DeviceID+":u1:active" || pgScalar(t, url, "SELECT count(*)::text FROM possessio_audit") != "1" {
		t.Error("visão do gate")
	}
	d, err := store.ByJKT("J1")
	if err != nil || d == nil || d.AttestationLevel != Attested {
		t.Fatal(err)
	}
	if used, _ := store.KeyUsed(d.SPKIS256); !used {
		t.Error("chave usada")
	}
}

func TestPostgresRebindRenewAndRevokeAreSeenByTheGate(t *testing.T) {
	h := newHarness()
	store, url := pgStore(t)
	s := pgService(t, h, store, store)
	r := enrollNew(t, s, caller("u1", "J1"), p256())
	x5t := r.Certificate.X5tS256()
	h.clock.advance(time.Minute)
	if _, err := s.Rebind(caller("u1", "J2"), x5t); err != nil {
		t.Fatal(err)
	}
	if gateView(t, url, "J2") != r.DeviceID+":u1:active" || gateView(t, url, "J1") != r.DeviceID+":u1:active" {
		t.Error("a chave anterior vale durante a troca")
	}
	h.clock.advance(time.Minute)
	if _, err := s.Renew(caller("u1", "J2"), x5t, csrOf(p256())); err != nil {
		t.Fatal(err)
	}
	if p, _ := store.WithPendingRevocations(); len(p) != 1 {
		t.Error("pendência")
	}
	h.clock.advance(time.Minute)
	if err := s.Revoke("admin", r.DeviceID, "req-revoke"); err != nil {
		t.Fatal(err)
	}
	if gateView(t, url, "J2") != r.DeviceID+":u1:revoked" {
		t.Error(gateView(t, url, "J2"))
	}
	if p, _ := store.WithPendingRevocations(); len(p) != 0 {
		t.Error("a CA revogou os dois certificados")
	}
	if id, err := store.VerifyAuditChain(); err != nil || id != 0 {
		t.Error(id, err)
	}
}

type brokenAudit struct{ AuditLog }

func (b brokenAudit) Append(e AuditEntry) error {
	if err := b.AuditLog.Append(e); err != nil {
		return err
	}
	return errors.New("SIEM fora")
}

type brokenTx struct{ s *PostgresEnrollmentStore }

func (b brokenTx) Run(work func(DeviceRegistry, AuditLog) error) error {
	return b.s.Run(func(r DeviceRegistry, a AuditLog) error { return work(r, brokenAudit{a}) })
}

func TestPostgresRegistryAndAuditCommitTogether(t *testing.T) {
	h := newHarness()
	store, url := pgStore(t)
	if _, err := tryEnroll(pgService(t, h, store, brokenTx{store}), caller("u1", "J1"), p256()); err == nil {
		t.Fatal("devia falhar")
	}
	for _, tbl := range []string{"possessio_devices", "possessio_audit", "possessio_used_keys"} {
		if n := pgScalar(t, url, "SELECT count(*)::text FROM "+tbl); n != "0" {
			t.Errorf("sem auditoria, sem registro: %s=%s", tbl, n)
		}
	}
}

func TestPostgresConcurrentWriteIsRefused(t *testing.T) {
	h := newHarness()
	store, _ := pgStore(t)
	r := enrollNew(t, pgService(t, h, store, store), caller("u1", "J1"), p256())
	before, _ := store.ByID(r.DeviceID)
	a := before.withState(Suspended, before.UpdatedAt.Add(time.Second))
	if err := store.Replace(*before, a); err != nil {
		t.Fatal(err)
	}
	b := before.withJKT("J9", before.UpdatedAt.Add(2*time.Second))
	if err := store.Replace(*before, b); !errors.Is(err, ErrConflict) {
		t.Error(err)
	}
	if d, _ := store.ByID(r.DeviceID); d.State != Suspended {
		t.Error(d.State)
	}
}

func TestPostgresAuditChainDetectsTampering(t *testing.T) {
	h := newHarness()
	store, url := pgStore(t)
	s := pgService(t, h, store, store)
	r := enrollNew(t, s, caller("u1", "J1"), p256())
	if err := s.Suspend("admin", r.DeviceID, "req-2"); err != nil {
		t.Fatal(err)
	}
	if err := s.Resume("admin", r.DeviceID, "req-3"); err != nil {
		t.Fatal(err)
	}
	if id, err := store.VerifyAuditChain(); err != nil || id != 0 {
		t.Fatal(id, err)
	}
	pgExec(t, url, "UPDATE possessio_audit SET actor = 'outro' WHERE id = (SELECT min(id) + 1 FROM possessio_audit)")
	if id, _ := store.VerifyAuditChain(); id == 0 {
		t.Error("adulteração não detectada")
	}
}

func TestPostgresUsedKeyNeverComesBack(t *testing.T) {
	h := newHarness()
	store, _ := pgStore(t)
	s := pgService(t, h, store, store)
	k := p256()
	r := enrollNew(t, s, caller("u1", "J1"), k)
	if err := s.Revoke("admin", r.DeviceID, "req-revoke"); err != nil {
		t.Fatal(err)
	}
	_, err := tryEnroll(s, steppedUp("u1", "J5"), k)
	expect(t, KeyReused, err)
	if d, _ := store.ByJKT("J5"); d != nil {
		t.Error("J5")
	}
}

func TestPostgresPendingAttestationRoundTrips(t *testing.T) {
	h := newHarness()
	store, url := pgStore(t)
	s := pgService(t, h, store, store)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	r, err := s.EnrollPendingAttestation(c, ch.Value, csrOf(p256()), "apple-appattest")
	if err != nil {
		t.Fatal(err)
	}
	if gateView(t, url, "J1") != r.DeviceID+":u1:pending_attestation" {
		t.Error(gateView(t, url, "J1"))
	}
	if p, _ := store.WithPendingAttestation(); len(p) != 1 || !p[0].AttestationDueAt.Equal(t0.Add(5*time.Minute)) {
		t.Errorf("%+v", p)
	}
	h.clock.advance(6 * time.Minute)
	if s.Sweep() != 1 || gateView(t, url, "J1") != r.DeviceID+":u1:revoked" {
		t.Error("prazo")
	}
}

func TestPostgresCRLNumberStoreAgainstARealDatabase(t *testing.T) {
	url := pgURL(t)
	pgStore(t) // aplica deploy/sql
	pgExec(t, url, "TRUNCATE possessio_crl_numbers")
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	checkCRLStore(t, NewPostgresCRLNumberStore(pool))
	// o gatilho recusa voltar o número mesmo por fora do contador
	c, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(context.Background()) }()
	if _, err := c.Exec(context.Background(), "UPDATE possessio_crl_numbers SET crl_number = 1"); err == nil {
		t.Fatal("UPDATE para trás passou")
	}
}
