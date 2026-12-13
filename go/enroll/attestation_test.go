// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// Atestação depois da matrícula (achado do SDK): no iOS a App Attest só se vincula à chave mTLS depois do
// certificado instalado. O aparelho fica pendente por um prazo curto; sem atestação válida não vira ativo
// e o certificado é revogado no fim do prazo.

type fakeInstalled struct {
	mu    sync.Mutex
	calls int
	// attestedSPKI devolvido no resultado, como a Key Attestation do Android faz
	attestedSPKI []byte
}

// Evidência de teste: Evidence[0] é o clientDataHash que o app calculou.
func (f *fakeInstalled) VerifyInstalledKey(e InstalledKeyEvidence, clientDataHash []byte, now time.Time) (InstalledKeyResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if e.Format != "apple-appattest" || len(e.Evidence) != 1 || !bytes.Equal(e.Evidence[0], clientDataHash) {
		return InstalledKeyResult{}, errors.New("nonce")
	}
	return InstalledKeyResult{Level: Attested, AttestedSPKI: f.attestedSPKI}, nil
}

func clientHash(challenge, jkt, spki string) []byte {
	h := sha256.Sum256([]byte("possessio-attest-v1." + challenge + "." + jkt + "." + spki))
	return h[:]
}

type pending struct {
	h   *harness
	s   *EnrollmentService
	r   *EnrollmentResult
	key string // spkiS256 da chave mTLS
	c   Caller
}

func enrollPending(t *testing.T) pending {
	h := newHarness()
	s := h.service(t)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	k := p256()
	r, err := s.EnrollPendingAttestation(c, ch.Value, csrOf(k), "apple-appattest")
	if err != nil {
		t.Fatal(err)
	}
	return pending{h, s, r, spkiS256(k), c}
}

func (p pending) complete(t *testing.T, c Caller, hash func(ch string) []byte) error {
	t.Helper()
	ch, err := p.s.NewChallenge(c)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.s.CompleteAttestation(c, p.r.Certificate.X5tS256(), ch.Value,
		InstalledKeyEvidence{Format: "apple-appattest", Evidence: [][]byte{hash(ch.Value)}, KeyID: "k"})
	return err
}

func (p pending) good(ch string) []byte { return clientHash(ch, p.c.JKT, p.key) }

func TestPendingDeviceIsIssuedButNotActive(t *testing.T) {
	p := enrollPending(t)
	d := p.h.device(t, p.r.DeviceID)
	if d.State != PendingAttestation || d.AttestationLevel != Unattested || d.DeviceRecord().Active || !d.AttestationDueAt.Equal(t0.Add(5*time.Minute)) {
		t.Errorf("%+v", d)
	}
	if p.r.AttestationLevel != Unattested || !p.r.AttestationDueAt.Equal(t0.Add(5*time.Minute)) {
		t.Errorf("%+v", p.r)
	}
	if b, _ := p.h.registry.Reader(p.h.audit).HasBoundDevice("u1"); b {
		t.Error("pendente não conta como aparelho vinculado para o gate")
	}
	es := p.h.audit.Entries()
	if es[len(es)-1].Action != "enroll" || es[len(es)-1].After["state"] != "pending_attestation" {
		t.Errorf("%+v", es[len(es)-1])
	}
}

func TestOnlyConfiguredFormatsMayAttestLater(t *testing.T) {
	h := newHarness()
	s := h.service(t)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	_, err := s.EnrollPendingAttestation(c, ch.Value, csrOf(p256()), "android-key")
	expect(t, AttestationRequired, err)
	if len(h.issuer.issued) != 0 {
		t.Error("emitiu")
	}
}

func TestValidAttestationActivatesTheDevice(t *testing.T) {
	p := enrollPending(t)
	p.h.clock.advance(time.Minute)
	if err := p.complete(t, p.c, p.good); err != nil {
		t.Fatal(err)
	}
	d := p.h.device(t, p.r.DeviceID)
	if d.State != Active || d.AttestationLevel != Attested || !d.AttestationDueAt.IsZero() || !d.DeviceRecord().Active {
		t.Errorf("%+v", d)
	}
	es := p.h.audit.Entries()
	if e := es[len(es)-1]; e.Action != "attest" || e.Before["state"] != "pending_attestation" || e.After["state"] != "active" || e.After["attestation"] != "attested" {
		t.Errorf("%+v", e)
	}
	if p.s.Sweep() != 0 || len(p.h.issuer.revoked) != 0 {
		t.Error("ativo não é revogado")
	}
}

func TestAttestationBoundToAnotherKeyOrSessionIsRefused(t *testing.T) {
	p := enrollPending(t)
	otherKey := func(ch string) []byte { return clientHash(ch, p.c.JKT, spkiS256(p256())) }
	expect(t, AttestationInvalid, p.complete(t, p.c, otherKey))
	otherSession := func(ch string) []byte { return clientHash(ch, "J9", p.key) }
	expect(t, AttestationInvalid, p.complete(t, p.c, otherSession))
	if d := p.h.device(t, p.r.DeviceID); d.State != PendingAttestation {
		t.Error("continua pendente")
	}
	refused := 0
	for _, e := range p.h.audit.Entries() {
		if e.Action == "attestation_refused" {
			refused++
		}
	}
	if refused != 2 {
		t.Error("recusa auditada", refused)
	}
	// e ainda dá para atestar dentro do prazo
	if err := p.complete(t, p.c, p.good); err != nil {
		t.Fatal(err)
	}
}

func TestAttestedKeyMustBeTheMTLSKey(t *testing.T) { // Key Attestation devolve a chave atestada
	p := enrollPending(t)
	p.h.installed.attestedSPKI = spkiOf(p256())
	expect(t, AttestationInvalid, p.complete(t, p.c, p.good))
}

func TestAttestationChallengeIsSingleUseAndBoundToTheSession(t *testing.T) {
	p := enrollPending(t)
	ch, _ := p.s.NewChallenge(caller("u1", "J2"))
	_, err := p.s.CompleteAttestation(p.c, p.r.Certificate.X5tS256(), ch.Value, InstalledKeyEvidence{Format: "apple-appattest", Evidence: [][]byte{p.good(ch.Value)}})
	expect(t, ChallengeKeyMismatch, err)
	ch2, _ := p.s.NewChallenge(p.c)
	ev := InstalledKeyEvidence{Format: "apple-appattest", Evidence: [][]byte{p.good(ch2.Value)}}
	if _, err := p.s.CompleteAttestation(p.c, p.r.Certificate.X5tS256(), ch2.Value, ev); err != nil {
		t.Fatal(err)
	}
	_, err = p.s.CompleteAttestation(p.c, p.r.Certificate.X5tS256(), ch2.Value, ev)
	expect(t, ChallengeUnknown, err)
}

func TestAttestationNeedsTheCertificateTheUserAndAPendingDevice(t *testing.T) {
	p := enrollPending(t)
	ch, _ := p.s.NewChallenge(p.c)
	_, err := p.s.CompleteAttestation(p.c, "", ch.Value, InstalledKeyEvidence{})
	expect(t, CertificateRequired, err)
	ch, _ = p.s.NewChallenge(caller("u2", "J1"))
	_, err = p.s.CompleteAttestation(caller("u2", "J1"), p.r.Certificate.X5tS256(), ch.Value, InstalledKeyEvidence{})
	expect(t, UserMismatch, err)
	if err := p.complete(t, p.c, p.good); err != nil {
		t.Fatal(err)
	}
	expect(t, AttestationNotPending, p.complete(t, p.c, p.good))
}

func TestPendingDeviceCannotRenewOrRebindButCountsForStepUp(t *testing.T) {
	p := enrollPending(t)
	_, err := p.s.Renew(p.c, p.r.Certificate.X5tS256(), csrOf(p256()))
	expect(t, DeviceNotActive, err)
	_, err = p.s.Rebind(caller("u1", "J2"), p.r.Certificate.X5tS256())
	expect(t, DeviceNotActive, err)
	expect(t, DeviceNotActive, p.s.Suspend("admin", p.r.DeviceID, "r1"))
	_, err = tryEnroll(p.s, caller("u1", "J3"), p256())
	expect(t, StepUpRequired, err)
}

func TestMissedDeadlineRevokesTheDeviceAndItsCertificate(t *testing.T) {
	p := enrollPending(t)
	p.h.clock.advance(5*time.Minute + time.Second)
	expect(t, AttestationExpired, p.complete(t, p.c, p.good))
	if n := p.s.Sweep(); n != 1 {
		t.Fatal(n)
	}
	d := p.h.device(t, p.r.DeviceID)
	if d.State != Revoked || len(d.PendingRevocations) != 0 {
		t.Errorf("%+v", d)
	}
	if !slices.Equal(p.h.issuer.revoked, []string{p.r.Certificate.Serial}) || !slices.Equal(p.h.issuer.causes, []RevocationCause{AttestationMissing}) {
		t.Error(p.h.issuer.revoked, p.h.issuer.causes)
	}
	actions := map[string]int{}
	for _, e := range p.h.audit.Entries() {
		actions[e.Action]++
	}
	if actions["attestation_expired"] != 1 || actions["certificate_revoked"] != 1 {
		t.Error(actions)
	}
	if msgs := p.h.notifier.messages; len(msgs) == 0 || msgs[len(msgs)-1] != "revoked:u1:"+p.r.DeviceID+":[J1]" {
		t.Error(msgs)
	}
	if p.s.Sweep() != 0 {
		t.Error("uma vez só")
	}
}

func TestDeadlineRevocationSurvivesACAOutage(t *testing.T) {
	p := enrollPending(t)
	p.h.clock.advance(6 * time.Minute)
	p.h.issuer.down = true
	if p.s.Sweep() != 0 {
		t.Error("CA fora")
	}
	if d := p.h.device(t, p.r.DeviceID); d.State != Revoked || len(d.PendingRevocations) != 1 {
		t.Errorf("o cadastro recusa antes da CA: %+v", d)
	}
	p.h.issuer.down = false
	if p.s.Sweep() != 1 {
		t.Error("CA de volta")
	}
}

func TestAttestationWindowIsShort(t *testing.T) {
	d := DefaultEnrollmentConfig()
	if d.AttestationWindow() != 5*time.Minute {
		t.Error(d.AttestationWindow())
	}
	for _, w := range []time.Duration{0, -time.Second, 10*time.Minute + time.Second} {
		if _, err := d.WithAttestationWindow(w); err == nil {
			t.Error(w)
		}
	}
	if _, err := d.WithAttestationWindow(10 * time.Minute); err != nil {
		t.Error(err)
	}
}

func TestPendingEnrollmentNeedsAVerifier(t *testing.T) {
	h := newHarness()
	h.installed = nil
	s, err := NewEnrollmentService(Deps{Config: h.config, Clock: h.clock.Now, Challenges: h.challenges, Attestation: h.attestation,
		Issuer: h.issuer, Registry: h.registry, Audit: h.audit})
	if err != nil {
		t.Fatal(err)
	}
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	_, err = s.EnrollPendingAttestation(c, ch.Value, csrOf(p256()), "apple-appattest")
	expect(t, AttestationRequired, err)
}

func TestClientDataHashMatchesTheSDK(t *testing.T) { // BK-B8, BK-B15
	got, err := ClientDataHash("q83vEjRWeJA_-_-_", "J1", "-")
	if err != nil || !bytes.Equal(got, clientHash("q83vEjRWeJA_-_-_", "J1", "-")) {
		t.Error(err)
	}
	for _, in := range [][3]string{{"a.b", "J", "S"}, {"", "J", "S"}, {"c", "J+", "S"}, {"c", "J", "S/"}} {
		if _, err := ClientDataHash(in[0], in[1], in[2]); err == nil {
			t.Error(in)
		}
	}
}
