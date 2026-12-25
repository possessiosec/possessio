// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto/ecdsa"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/der"
	"possessiosec.com/possessio/go/server"
)

// Renovação, nova sessão e revogação, validade, cadastro e CSR.

type fixture struct {
	h      *harness
	s      *EnrollmentService
	first  *EnrollmentResult
	key    []byte
	sess   Caller
	keyRaw *ecdsa.PrivateKey
}

func enrolled(t *testing.T) fixture {
	h := newHarness()
	s := h.service(t)
	k := p256()
	sess := caller("u1", "J1")
	return fixture{h: h, s: s, first: enrollNew(t, s, sess, k), key: spkiOf(k), sess: sess, keyRaw: k}
}

// ---- Renovação (BK-A14) ----

func TestRenewsWithANewKeyAndKeepsTheDevice(t *testing.T) {
	f := enrolled(t)
	f.h.clock.advance(20 * 24 * time.Hour)
	next := p256()
	r, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), csrOf(next))
	if err != nil {
		t.Fatal(err)
	}
	d := f.h.device(t, f.first.DeviceID)
	if r.DeviceID != f.first.DeviceID || r.Certificate.Serial == f.first.Certificate.Serial || d.X5tS256 != r.Certificate.X5tS256() ||
		d.SPKIS256 != spkiS256(next) || d.AttestationLevel != Attested || f.h.attestation.calls != 1 || f.h.issuer.issued[1].DeviceID != f.first.DeviceID {
		t.Errorf("%+v", d)
	}
}

func TestOldCertificateIsRevokedOnlyAfterTheGracePeriod(t *testing.T) {
	f := enrolled(t)
	if _, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), csrOf(p256())); err != nil {
		t.Fatal(err)
	}
	if n := f.s.Sweep(); n != 0 || len(f.h.issuer.revoked) != 0 {
		t.Fatal("cedo")
	}
	f.h.clock.advance(10 * time.Minute)
	if n := f.s.Sweep(); n != 1 || !slices.Equal(f.h.issuer.revoked, []string{f.first.Certificate.Serial}) {
		t.Fatal(f.h.issuer.revoked)
	}
	if n := f.s.Sweep(); n != 0 || len(f.h.device(t, f.first.DeviceID).PendingRevocations) != 0 {
		t.Error("revoga uma vez só")
	}
}

func TestSweepKeepsPendingRevocationWhenTheCAIsDown(t *testing.T) {
	f := enrolled(t)
	if _, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), csrOf(p256())); err != nil {
		t.Fatal(err)
	}
	f.h.clock.advance(11 * time.Minute)
	f.h.issuer.down = true
	if f.s.Sweep() != 0 {
		t.Error("CA fora")
	}
	f.h.issuer.down = false
	if f.s.Sweep() != 1 {
		t.Error("CA de volta")
	}
}

func TestRenewalCSRMayNameTheDevice(t *testing.T) {
	f := enrolled(t)
	if _, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), named(f.first.DeviceID).build()); err != nil {
		t.Fatal(err)
	}
}

func TestRenewalCSRNamingAnythingElseIsRefused(t *testing.T) {
	f := enrolled(t)
	_, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), named("AnotherDeviceId1234567").build())
	expect(t, BadCSR, err)
}

func TestSupersededCertificateIsRevokedAsSuperseded(t *testing.T) {
	f := enrolled(t)
	if _, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), csrOf(p256())); err != nil {
		t.Fatal(err)
	}
	f.h.clock.advance(10 * time.Minute)
	f.s.Sweep()
	if !slices.Equal(f.h.issuer.causes, []RevocationCause{Superseded}) {
		t.Error(f.h.issuer.causes)
	}
}

func TestSameKeyIsRefused(t *testing.T) {
	f := enrolled(t)
	_, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), csrOf(f.keyRaw))
	expect(t, KeyReused, err)
}

func TestKeyOfAnotherDeviceIsRefused(t *testing.T) {
	f := enrolled(t)
	other := p256()
	enrollNew(t, f.s, caller("u2", "J9"), other)
	_, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), csrOf(other))
	expect(t, KeyReused, err)
}

func TestRenewNeedsTheCurrentCertificate(t *testing.T) {
	f := enrolled(t)
	_, err := f.s.Renew(f.sess, "", csrOf(p256()))
	expect(t, CertificateRequired, err)
	_, err = f.s.Renew(f.sess, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", csrOf(p256()))
	expect(t, DeviceUnknown, err)
	if _, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), csrOf(p256())); err != nil {
		t.Fatal(err)
	}
	// o certificado anterior, ainda em carência, não renova de novo
	_, err = f.s.Renew(f.sess, f.first.Certificate.X5tS256(), csrOf(p256()))
	expect(t, DeviceUnknown, err)
}

func TestRenewNeedsTheSessionKeyOfTheSameUser(t *testing.T) {
	f := enrolled(t)
	_, err := f.s.Renew(caller("u1", "J2"), f.first.Certificate.X5tS256(), csrOf(p256()))
	expect(t, KeyNotRegistered, err)
	_, err = f.s.Renew(caller("u2", "J1"), f.first.Certificate.X5tS256(), csrOf(p256()))
	expect(t, UserMismatch, err)
}

func TestSuspendedOrRevokedDeviceDoesNotRenew(t *testing.T) {
	f := enrolled(t)
	x5t := f.first.Certificate.X5tS256()
	if err := f.s.Suspend("admin", f.first.DeviceID, "r1"); err != nil {
		t.Fatal(err)
	}
	_, err := f.s.Renew(f.sess, x5t, csrOf(p256()))
	expect(t, DeviceNotActive, err)
	if err := f.s.Resume("admin", f.first.DeviceID, "r2"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Revoke("admin", f.first.DeviceID, "r3"); err != nil {
		t.Fatal(err)
	}
	_, err = f.s.Renew(f.sess, x5t, csrOf(p256()))
	expect(t, DeviceNotActive, err)
}

func TestRenewalIsAudited(t *testing.T) {
	f := enrolled(t)
	r, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), csrOf(p256()))
	if err != nil {
		t.Fatal(err)
	}
	es := f.h.audit.Entries()
	e := es[len(es)-1]
	if e.Action != "renew" || e.Before["serial"] != f.first.Certificate.Serial || e.After["serial"] != r.Certificate.Serial {
		t.Errorf("%+v", e)
	}
}

// ---- Nova sessão, suspensão e revogação (BK-A19, S5) ----

func TestNewSessionKeyIsBoundWithTheDeviceCertificate(t *testing.T) {
	f := enrolled(t)
	x5t := f.first.Certificate.X5tS256()
	d, err := f.s.Rebind(caller("u1", "J2"), x5t)
	if err != nil || d.CurrentJKT != "J2" || d.PreviousJKT != "J1" {
		t.Fatal(d, err)
	}
	d, err = f.s.Rebind(caller("u1", "J3"), x5t)
	if err != nil || d.CurrentJKT != "J3" || d.PreviousJKT != "J2" {
		t.Fatal(d, err)
	}
	es := f.h.audit.Entries()
	if es[len(es)-1].Action != "rebind" {
		t.Error("auditoria")
	}
}

func TestRebindingTheCurrentKeyChangesNothing(t *testing.T) {
	f := enrolled(t)
	before := len(f.h.audit.Entries())
	d, err := f.s.Rebind(caller("u1", "J1"), f.first.Certificate.X5tS256())
	if err != nil || d.CurrentJKT != "J1" || d.PreviousJKT != "" || len(f.h.audit.Entries()) != before {
		t.Error(d, err)
	}
}

func TestRebindNeedsCertificateUserAndActiveDevice(t *testing.T) {
	f := enrolled(t)
	x5t := f.first.Certificate.X5tS256()
	_, err := f.s.Rebind(caller("u1", "J2"), "")
	expect(t, CertificateRequired, err)
	_, err = f.s.Rebind(caller("u1", "J2"), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	expect(t, DeviceUnknown, err)
	_, err = f.s.Rebind(caller("u2", "J2"), x5t)
	expect(t, UserMismatch, err)
	if err := f.s.Suspend("admin", f.first.DeviceID, "r1"); err != nil {
		t.Fatal(err)
	}
	_, err = f.s.Rebind(caller("u1", "J2"), x5t)
	expect(t, DeviceNotActive, err)
}

func TestKeyBoundToAnotherDeviceIsNotMoved(t *testing.T) {
	f := enrolled(t)
	enrollNew(t, f.s, steppedUp("u1", "K1"), p256())
	_, err := f.s.Rebind(caller("u1", "K1"), f.first.Certificate.X5tS256())
	expect(t, JKTAlreadyBound, err)
}

func TestRevocationRevokesEveryCertificateAndNotifies(t *testing.T) {
	f := enrolled(t)
	renewed, err := f.s.Renew(f.sess, f.first.Certificate.X5tS256(), csrOf(p256()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Rebind(caller("u1", "J2"), renewed.Certificate.X5tS256()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Revoke("admin", f.first.DeviceID, "r9"); err != nil {
		t.Fatal(err)
	}
	d := f.h.device(t, f.first.DeviceID)
	if d.State != Revoked || len(d.PendingRevocations) != 0 {
		t.Errorf("%+v", d)
	}
	if !slices.Equal(f.h.issuer.revoked, []string{renewed.Certificate.Serial, f.first.Certificate.Serial}) ||
		!slices.Equal(f.h.issuer.causes, []RevocationCause{DeviceRevokedCause, DeviceRevokedCause}) {
		t.Error(f.h.issuer.revoked, f.h.issuer.causes)
	}
	msgs := f.h.notifier.messages
	if msgs[len(msgs)-1] != "revoked:u1:"+f.first.DeviceID+":[J2, J1]" {
		t.Error(msgs)
	}
	var rev *AuditEntry
	certs := 0
	for _, e := range f.h.audit.Entries() {
		if e.Action == "revoke" && rev == nil {
			e := e
			rev = &e
		}
		if e.Action == "certificate_revoked" {
			certs++
		}
	}
	if rev == nil || certs != 2 || rev.Actor != "admin" || rev.RequestID != "r9" || rev.Before["state"] != "active" || rev.After["state"] != "revoked" {
		t.Errorf("%+v %d", rev, certs)
	}
}

func TestRevocationIsFinalAndIdempotent(t *testing.T) {
	f := enrolled(t)
	id := f.first.DeviceID
	if err := f.s.Revoke("admin", id, "r1"); err != nil {
		t.Fatal(err)
	}
	audits := len(f.h.audit.Entries())
	if err := f.s.Revoke("admin", id, "r2"); err != nil || len(f.h.audit.Entries()) != audits || len(f.h.issuer.revoked) != 1 {
		t.Error("idempotente")
	}
	expect(t, DeviceNotActive, f.s.Resume("admin", id, "r3"))
	expect(t, DeviceNotActive, f.s.Suspend("admin", id, "r4"))
	expect(t, DeviceUnknown, f.s.Revoke("admin", "nope", "r5"))
}

func TestRegistryIsRevokedEvenWhenTheCAIsDown(t *testing.T) {
	f := enrolled(t)
	f.h.issuer.down = true
	if err := f.s.Revoke("admin", f.first.DeviceID, "r1"); err != nil {
		t.Fatal(err)
	}
	d := f.h.device(t, f.first.DeviceID)
	if d.State != Revoked || len(d.PendingRevocations) != 1 || d.PendingRevocations[0].Serial != f.first.Certificate.Serial {
		t.Fatalf("%+v", d)
	}
	f.h.issuer.down = false
	if f.s.Sweep() != 1 || !slices.Equal(f.h.issuer.revoked, []string{f.first.Certificate.Serial}) {
		t.Error("a varredura termina a revogação")
	}
}

func TestSuspendAndResume(t *testing.T) {
	f := enrolled(t)
	id := f.first.DeviceID
	if err := f.s.Suspend("admin", id, "r1"); err != nil {
		t.Fatal(err)
	}
	if d := f.h.device(t, id); d.State != Suspended || d.DeviceRecord().Active {
		t.Error("suspenso")
	}
	f.h.clock.advance(time.Minute)
	if err := f.s.Resume("admin", id, "r2"); err != nil {
		t.Fatal(err)
	}
	if d := f.h.device(t, id); d.State != Active || !d.UpdatedAt.Equal(t0.Add(time.Minute)) {
		t.Error("retomado")
	}
	// repetir não escreve de novo nem anexa à auditoria (BK-CD82)
	f.h.clock.advance(time.Minute)
	before, n := f.h.device(t, id), len(f.h.audit.Entries())
	if err := f.s.Resume("admin", id, "r3"); err != nil {
		t.Fatal(err)
	}
	if d := f.h.device(t, id); !d.Equal(before) || len(f.h.audit.Entries()) != n {
		t.Error("repetição mudou o cadastro ou a auditoria")
	}
	if err := f.s.Suspend("admin", id, "r4"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Suspend("admin", id, "r5"); err != nil || len(f.h.audit.Entries()) != n+1 {
		t.Errorf("segunda suspensão: %v, %d linhas", err, len(f.h.audit.Entries())-n)
	}
}

// ---- Validade (BK-A13, BK-A35) ----

func TestDefaultIsThirtyDaysWithTenPercentJitter(t *testing.T) {
	h := newHarness()
	s := h.service(t)
	ends := map[time.Time]bool{}
	for i := range 40 {
		jkt := "J" + string(rune('A'+i))
		r := enrollNew(t, s, caller("u-"+jkt, jkt), p256())
		life := r.Certificate.NotAfter.Sub(r.Certificate.NotBefore)
		if life < 27*24*time.Hour || life > 33*24*time.Hour || !r.Certificate.NotBefore.Equal(t0) {
			t.Fatal(life)
		}
		ends[r.Certificate.NotAfter] = true
	}
	if len(ends) <= 10 {
		t.Error("a variação espalha os vencimentos")
	}
}

func TestRenewAfterIsTwoThirdsOfTheLifetime(t *testing.T) {
	r := enrollNew(t, newHarness().service(t), caller("u1", "J1"), p256())
	life := r.Certificate.NotAfter.Sub(r.Certificate.NotBefore)
	if !r.RenewAfter.Equal(r.Certificate.NotBefore.Add(life * 2 / 3)) {
		t.Error(r.RenewAfter)
	}
}

func TestNeverEndsAfterTheIssuingIntermediate(t *testing.T) {
	h := newHarness()
	h.issuer.caNotAfter = t0.Add(10 * 24 * time.Hour)
	r := enrollNew(t, h.service(t), caller("u1", "J1"), p256())
	if !r.Certificate.NotAfter.Equal(h.issuer.caNotAfter) || !h.issuer.issued[0].NotAfter.Equal(h.issuer.caNotAfter) {
		t.Error(r.Certificate.NotAfter)
	}
}

func TestRefusesWhenTheIntermediateLeavesLessThanTheMinimum(t *testing.T) {
	h := newHarness()
	h.issuer.caNotAfter = t0.Add(12 * time.Hour)
	_, err := tryEnroll(h.service(t), caller("u1", "J1"), p256())
	expect(t, CAExpiresTooSoon, err)
	if len(h.issuer.issued) != 0 {
		t.Error("emitiu")
	}
}

func TestConfigurationIsValidated(t *testing.T) {
	d := DefaultEnrollmentConfig()
	if _, err := d.WithValidity(0); err == nil {
		t.Error("validade zero")
	}
	for _, j := range []float64{0.6, -0.1} {
		if _, err := d.WithJitter(j); err == nil {
			t.Error(j)
		}
	}
	if _, err := d.WithRenewalGrace(-time.Second); err == nil {
		t.Error("carência negativa")
	}
	if c, err := d.WithValidity(7 * 24 * time.Hour); err != nil || c.Validity() != 7*24*time.Hour {
		t.Error(err)
	}
}

// ---- Cadastro: um escritor, observações só anexadas, cache curto e falha fechada (BK-A30..A33) ----

func TestObservationIsAppendedAndNeverChangesTheDevice(t *testing.T) {
	f := enrolled(t)
	reader := f.h.registry.Reader(f.h.audit)
	before := f.h.device(t, f.first.DeviceID)
	x5t := f.first.Certificate.X5tS256()
	_ = reader.Observe(Observation{At: t0, Source: "gate", DeviceID: f.first.DeviceID, Subject: "u1", JKT: "J1", X5tS256: x5t, RouteID: "accounts", Outcome: "allow"})
	// tentativa de vincular outra chave ao aparelho pela via de observação
	_ = reader.Observe(Observation{At: t0, Source: "gate", DeviceID: f.first.DeviceID, Subject: "u1", JKT: "EVIL", RouteID: "accounts", Outcome: "allow"})
	if !f.h.device(t, f.first.DeviceID).Equal(before) || len(f.h.registry.Observations()) != 2 {
		t.Error("mudou")
	}
	es := f.h.audit.Entries()
	last := es[len(es)-1]
	if last.Action != "observation_refused" || last.Actor != "gate" || last.DeviceID != f.first.DeviceID {
		t.Errorf("%+v", last)
	}
	if r, _ := reader.FindByJKT("EVIL"); r != nil {
		t.Error("EVIL")
	}
}

func TestObservationForAnotherUserIsRefusedAndAudited(t *testing.T) {
	f := enrolled(t)
	_ = f.h.registry.Reader(f.h.audit).Observe(Observation{At: t0, Source: "idp", DeviceID: f.first.DeviceID, Subject: "u2", JKT: "J1", Outcome: "allow"})
	es := f.h.audit.Entries()
	if es[len(es)-1].Action != "observation_refused" {
		t.Error("não auditou")
	}
}

func TestFindsByCurrentAndPreviousJKTAndMapsToTheValidatorRecord(t *testing.T) {
	f := enrolled(t)
	x5t := f.first.Certificate.X5tS256()
	if _, err := f.s.Rebind(caller("u1", "J2"), x5t); err != nil {
		t.Fatal(err)
	}
	reader := f.h.registry.Reader(f.h.audit)
	r, _ := reader.FindByJKT("J1")
	r2, _ := reader.FindByJKT("J2")
	byID, _ := reader.FindByDeviceID(f.first.DeviceID)
	byX5t, _ := reader.FindByX5t(x5t)
	if r == nil || !sameRecord(r, r2) || !sameRecord(r, byID) || !sameRecord(r, byX5t) || r.DeviceID != f.first.DeviceID ||
		r.Subject != "u1" || !slices.Equal(r.RegisteredJKTs, []string{"J2", "J1"}) || r.CertificateX5t == nil || *r.CertificateX5t != x5t || !r.Active {
		t.Errorf("%+v", r)
	}
	if b, _ := reader.HasBoundDevice("u1"); !b {
		t.Error("u1")
	}
	if b, _ := reader.HasBoundDevice("u2"); b {
		t.Error("u2")
	}
}

func sameRecord(a, b *server.DeviceRecord) bool {
	return a != nil && b != nil && a.DeviceID == b.DeviceID && a.Subject == b.Subject && slices.Equal(a.RegisteredJKTs, b.RegisteredJKTs) &&
		(a.CertificateX5t == nil) == (b.CertificateX5t == nil) && (a.CertificateX5t == nil || *a.CertificateX5t == *b.CertificateX5t) && a.Active == b.Active
}

func TestRevokedDeviceIsStillFoundButInactive(t *testing.T) {
	f := enrolled(t)
	if err := f.s.Revoke("admin", f.first.DeviceID, "r1"); err != nil {
		t.Fatal(err)
	}
	reader := f.h.registry.Reader(f.h.audit)
	r, _ := reader.FindByJKT("J1")
	b, _ := reader.HasBoundDevice("u1")
	if r == nil || r.Active || !b { // BK-X3: revogado não é ativo, mas continua contando como já vinculado
		t.Error("revogado")
	}
}

func TestAuditLogIsAppendOnly(t *testing.T) {
	f := enrolled(t)
	es := f.h.audit.Entries()
	es[0].After["state"] = "x"
	if f.h.audit.Entries()[0].After["state"] != "active" || len(f.h.audit.Entries()) == 0 {
		t.Error("a cópia mudou a auditoria")
	}
}

func TestCacheTTLCannotExceedSixtySeconds(t *testing.T) {
	f := enrolled(t)
	inner := f.h.registry.Reader(f.h.audit)
	if _, err := NewCachingRegistryReader(inner, 61*time.Second, f.h.clock.Now); err == nil {
		t.Error("61 s")
	}
	if _, err := NewCachingRegistryReader(inner, 60*time.Second, f.h.clock.Now); err != nil {
		t.Error(err)
	}
}

type countingReader struct {
	RegistryReader
	calls atomic.Int32
	down  atomic.Bool
}

func (c *countingReader) check() error {
	if c.down.Load() {
		return errors.New("sem conexão")
	}
	return nil
}
func (c *countingReader) FindByJKT(j string) (*server.DeviceRecord, error) {
	c.calls.Add(1)
	if err := c.check(); err != nil {
		return nil, err
	}
	return c.RegistryReader.FindByJKT(j)
}
func (c *countingReader) HasBoundDevice(s string) (bool, error) {
	c.calls.Add(1)
	if err := c.check(); err != nil {
		return false, err
	}
	return c.RegistryReader.HasBoundDevice(s)
}
func (c *countingReader) Observe(o Observation) error {
	if err := c.check(); err != nil {
		return err
	}
	return c.RegistryReader.Observe(o)
}

func TestCachedReadExpiresAfterTheTTL(t *testing.T) {
	f := enrolled(t)
	counting := &countingReader{RegistryReader: f.h.registry.Reader(f.h.audit)}
	cache, _ := NewCachingRegistryReader(counting, 60*time.Second, f.h.clock.Now)
	if r, _ := cache.FindByJKT("J1"); r == nil || !r.Active {
		t.Fatal("ativo")
	}
	if err := f.s.Revoke("admin", f.first.DeviceID, "r1"); err != nil {
		t.Fatal(err)
	}
	if r, _ := cache.FindByJKT("J1"); !r.Active || counting.calls.Load() != 1 {
		t.Error("ainda no cache")
	}
	f.h.clock.advance(60 * time.Second)
	if r, _ := cache.FindByJKT("J1"); r.Active || counting.calls.Load() != 2 {
		t.Error("revogação visível em até 60 s")
	}
}

func TestInvalidateDropsTheEntryAtOnce(t *testing.T) {
	f := enrolled(t)
	cache, _ := NewCachingRegistryReader(f.h.registry.Reader(f.h.audit), 60*time.Second, f.h.clock.Now)
	_, _ = cache.FindByJKT("J1")
	if err := f.s.Revoke("admin", f.first.DeviceID, "r1"); err != nil {
		t.Fatal(err)
	}
	cache.InvalidateAll()
	if r, _ := cache.FindByJKT("J1"); r.Active {
		t.Error("inválido")
	}
}

func TestOutageFailsClosedAndIsNeverServedFromAStaleEntry(t *testing.T) {
	f := enrolled(t)
	flaky := &countingReader{RegistryReader: f.h.registry.Reader(f.h.audit)}
	cache, _ := NewCachingRegistryReader(flaky, 60*time.Second, f.h.clock.Now)
	_, _ = cache.FindByJKT("J1")
	f.h.clock.advance(61 * time.Second)
	flaky.down.Store(true)
	if _, err := cache.FindByJKT("J1"); !errors.Is(err, ErrRegistryUnavailable) {
		t.Error(err)
	}
	if _, err := cache.HasBoundDevice("u1"); !errors.Is(err, ErrRegistryUnavailable) {
		t.Error(err)
	}
	// observação que falha não sobe: não pode mudar a decisão
	if err := cache.Observe(Observation{At: t0, Source: "gate", Subject: "u1", JKT: "J1", Outcome: "allow"}); err != nil {
		t.Error(err)
	}
}

func TestNegativeAnswersAreCachedToo(t *testing.T) {
	f := enrolled(t)
	counting := &countingReader{RegistryReader: f.h.registry.Reader(f.h.audit)}
	cache, _ := NewCachingRegistryReader(counting, 30*time.Second, f.h.clock.Now)
	a, _ := cache.FindByJKT("nope")
	b, _ := cache.FindByJKT("nope")
	if a != nil || b != nil || counting.calls.Load() != 1 {
		t.Error("negativa")
	}
}

// ---- CSR aceito pela matrícula: o formato BK-M4 que os SDKs geram, e nada mais (BK-A10) ----

const opensslCSR = "MIG5MGICAQAwADBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEiMGAGPc4iSdL9eiOQQ2vOUDA6gwzkqoSEeSXh4dDuGVuybzL-VUypWL4QJt2I3ZezSJ0GmlVm8vlj2cu_NPTegADAKBggqhkjOPQQDAgNHADBEAiAFsPzMI6_sxjWnayMNNHZXJ7xW1THS3jnoa_z0SM8edQIgJR37XUxczaJZNnNJDhdEzQxm8ppkzEL9fjB1ZP-XgwI"

func badCSR(t *testing.T, b []byte) {
	t.Helper()
	_, err := ParsePkcs10(b)
	expect(t, BadCSR, err)
}

func TestPkcs10AcceptsTheSDKFormat(t *testing.T) {
	k := p256()
	r, err := ParsePkcs10(csrOf(k))
	if err != nil || string(r.SPKIDER) != string(spkiOf(k)) || r.SPKIS256 != spkiS256(k) || !r.PublicKey.Equal(&k.PublicKey) || r.HasCommonName {
		t.Fatal(err)
	}
	if r, err := ParsePkcs10(b64url(opensslCSR)); err != nil || len(r.SPKIDER) != 91 {
		t.Fatal(err)
	}
}

func TestPkcs10CommonNameIsReadOnlyToCompareWithTheDeviceID(t *testing.T) {
	r, err := ParsePkcs10(named("AbCdEfGhIjKlMnOpQrStUv").build())
	if err != nil || !r.HasCommonName || r.CommonName != "AbCdEfGhIjKlMnOpQrStUv" {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(r.String()), "abcdefgh") {
		t.Error("o CN não aparece")
	}
}

func TestPkcs10RefusesEverythingElse(t *testing.T) {
	org := newSpec()
	org.subject = der.Seq(der.SetOf(der.Seq(hx("060355040A"), der.UTF8("Example"))))
	two := newSpec()
	two.subject = der.Seq(der.SetOf(der.Seq(hx("0603550403"), der.UTF8("a"))), der.SetOf(der.Seq(hx("0603550403"), der.UTF8("b"))))
	sig := newSpec()
	sig.corruptSignature = true
	other := newSpec()
	other.signWith = p256()
	attrs := newSpec()
	attrs.attributes = der.TLV(0xA0, der.Seq(hx("06092A864886F70D01090E"), der.SetOf(der.Seq())))
	noAttrs := newSpec()
	noAttrs.attributes = nil
	sha384 := newSpec()
	sha384.algorithm = hx("06082A8648CE3D040303")
	v1 := newSpec()
	v1.version = hx("020101")
	trailing := newSpec()
	trailing.trailing = []byte{0}
	for _, s := range []*csrSpec{org, two, sig, other, attrs, noAttrs, sha384, v1, trailing} {
		badCSR(t, s.build())
	}
	badCSR(t, nil)
	badCSR(t, []byte{})
	badCSR(t, []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff})
	badCSR(t, []byte{0x30, 0x81, 0x05, 0, 0, 0, 0, 0}) // comprimento não mínimo
	badCSR(t, make([]byte, MaxCSRLength+1))
}
