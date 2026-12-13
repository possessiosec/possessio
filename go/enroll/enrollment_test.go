// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pki"
)

// Desafio, CSR, atestação, passo a mais e escrita no cadastro (BK-A10..A16, A18).

func TestChallengeIsRandomAndBoundToTheCallerKey(t *testing.T) { // BK-A11
	s := newHarness().service(t)
	seen := map[string]bool{}
	for range 50 {
		c, err := s.NewChallenge(caller("u1", "J1"))
		if err != nil {
			t.Fatal(err)
		}
		if len(b64url(c.Value)) < 16 || c.JKT != "J1" || c.ExpiresAt.After(t0.Add(5*time.Minute)) || seen[c.Value] {
			t.Fatal(c)
		}
		seen[c.Value] = true
	}
}

func TestChallengeLifetimeCannotExceedFiveMinutes(t *testing.T) {
	if _, err := DefaultEnrollmentConfig().WithChallengeTTL(6 * time.Minute); err == nil {
		t.Error("6 min")
	}
}

func TestChallengeIsSingleUseEvenWhenTheFirstAttemptFails(t *testing.T) {
	s := newHarness().service(t)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	d := csrOf(p256())
	_, err := s.Enroll(c, ch.Value, d, nil)
	expect(t, AttestationRequired, err)
	_, err = s.Enroll(c, ch.Value, d, attest(ch.Value, d))
	expect(t, ChallengeUnknown, err)
}

func TestExpiredChallengeIsRefused(t *testing.T) {
	h := newHarness()
	s := h.service(t)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	h.clock.advance(5*time.Minute + time.Second)
	d := csrOf(p256())
	_, err := s.Enroll(c, ch.Value, d, attest(ch.Value, d))
	expect(t, ChallengeExpired, err)
}

func TestChallengeOfAnotherDPoPKeyIsRefused(t *testing.T) {
	h := newHarness()
	s := h.service(t)
	ch, _ := s.NewChallenge(caller("u1", "J1"))
	d := csrOf(p256())
	_, err := s.Enroll(caller("u1", "J2"), ch.Value, d, attest(ch.Value, d))
	expect(t, ChallengeKeyMismatch, err)
	if len(h.issuer.issued) != 0 {
		t.Error("emitiu")
	}
}

func TestUnknownChallengeIsRefused(t *testing.T) {
	s := newHarness().service(t)
	d := csrOf(p256())
	_, err := s.Enroll(caller("u1", "J1"), "AAAAAAAAAAAAAAAAAAAAAA", d, attest("AAAAAAAAAAAAAAAAAAAAAA", d))
	expect(t, ChallengeUnknown, err)
}

func TestEnrollsWithAttestation(t *testing.T) { // BK-A10, BK-A18
	h := newHarness()
	k := p256()
	r := enrollNew(t, h.service(t), caller("u1", "J1"), k)
	if r.AttestationLevel != Attested {
		t.Error(r.AttestationLevel)
	}
	d := h.device(t, r.DeviceID)
	if d.Subject != "u1" || d.CurrentJKT != "J1" || d.PreviousJKT != "" || d.Serial != r.Certificate.Serial ||
		d.X5tS256 != r.Certificate.X5tS256() || d.SPKIS256 != spkiS256(k) || d.State != Active || d.AttestationLevel != Attested ||
		!d.CreatedAt.Equal(t0) {
		t.Errorf("%+v", d)
	}
}

func TestAttestationNotCoveringTheCSRIsRefused(t *testing.T) {
	h := newHarness()
	s := h.service(t)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	other := csrOf(p256())
	_, err := s.Enroll(c, ch.Value, csrOf(p256()), attest(ch.Value, other))
	expect(t, AttestationInvalid, err)
	if len(h.issuer.issued) != 0 || len(h.registry.All()) != 0 {
		t.Error("escreveu")
	}
}

func TestMissingAttestationIsRefusedByDefault(t *testing.T) {
	h := newHarness()
	s := h.service(t)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	_, err := s.Enroll(c, ch.Value, csrOf(p256()), nil)
	expect(t, AttestationRequired, err)
	if len(h.issuer.issued) != 0 {
		t.Error("emitiu")
	}
}

func TestMissingAttestationIssuesReducedLevelWhenConfigured(t *testing.T) {
	h := newHarness()
	h.config = h.config.WithAllowUnattested(true)
	s := h.service(t)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	r, err := s.Enroll(c, ch.Value, csrOf(p256()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.AttestationLevel != Unattested || h.issuer.issued[0].AttestationLevel != Unattested || h.device(t, r.DeviceID).AttestationLevel != Unattested {
		t.Error("nível reduzido")
	}
}

func TestInvalidAttestationIsRefusedEvenWhenUnattestedIsAllowed(t *testing.T) {
	h := newHarness()
	h.config = h.config.WithAllowUnattested(true)
	s := h.service(t)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	_, err := s.Enroll(c, ch.Value, csrOf(p256()), &AttestationEvidence{Format: "test", Data: make([]byte, 32)})
	expect(t, AttestationInvalid, err)
}

func TestCertificateCarriesOnlyAnOpaqueDeviceID(t *testing.T) { // BK-A12
	h := newHarness()
	s := h.service(t)
	spec := newSpec()
	c := caller("12345678900", "J1")
	ch, _ := s.NewChallenge(c)
	d := spec.build()
	r, err := s.Enroll(c, ch.Value, d, attest(ch.Value, d))
	if err != nil {
		t.Fatal(err)
	}
	req := h.issuer.issued[0]
	if req.SANURI != "urn:possessio:device:"+r.DeviceID || req.DeviceID != r.DeviceID ||
		!regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`).MatchString(r.DeviceID) || !pki.IsValidDeviceID(r.DeviceID) ||
		strings.Contains(req.String(), "12345678900") || string(req.SPKIDER) != string(spkiOf(spec.keys)) {
		t.Errorf("%v", req)
	}
}

func TestCommonNameInTheFirstCSRIsRefused(t *testing.T) {
	// Na primeira matrícula o aparelho ainda não tem device_id: qualquer CN é dado que não pode ir à CA.
	h := newHarness()
	s := h.service(t)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	d := named("maria@example.com").build()
	_, err := s.Enroll(c, ch.Value, d, attest(ch.Value, d))
	expect(t, BadCSR, err)
	if len(h.issuer.issued) != 0 {
		t.Error("emitiu")
	}
}

func TestIssuanceRequestCarriesTheCSRForTheCA(t *testing.T) {
	h := newHarness()
	s := h.service(t)
	c := caller("u1", "J1")
	ch, _ := s.NewChallenge(c)
	d := csrOf(p256())
	if _, err := s.Enroll(c, ch.Value, d, attest(ch.Value, d)); err != nil {
		t.Fatal(err)
	}
	if string(h.issuer.issued[0].CSRDER) != string(d) {
		t.Error("CSR")
	}
}

func TestDeviceNamespaceIsConfigurable(t *testing.T) {
	h := newHarness()
	cfg, err := h.config.WithDeviceURIPrefix("urn:example:device:")
	if err != nil {
		t.Fatal(err)
	}
	h.config = cfg
	r := enrollNew(t, h.service(t), caller("u1", "J1"), p256())
	if h.issuer.issued[0].SANURI != "urn:example:device:"+r.DeviceID {
		t.Error(h.issuer.issued[0].SANURI)
	}
	if _, err := DefaultEnrollmentConfig().WithDeviceURIPrefix("https://example.com/"); err == nil {
		t.Error("prefixo https")
	}
}

func TestSecondDeviceNeedsStepUpAndNotifiesTheOthers(t *testing.T) { // BK-A15
	h := newHarness()
	s := h.service(t)
	first := enrollNew(t, s, caller("u1", "J1"), p256())
	if len(h.notifier.messages) != 0 {
		t.Error("avisou cedo")
	}
	_, err := tryEnroll(s, caller("u1", "J2"), p256())
	expect(t, StepUpRequired, err)
	second := enrollNew(t, s, steppedUp("u1", "J3"), p256())
	if len(h.notifier.messages) != 1 || h.notifier.messages[0] != "new:u1:"+second.DeviceID+":["+first.DeviceID+"]" {
		t.Error(h.notifier.messages)
	}
}

// O aparelho revogado ainda conta. Sem isso, revogar o aparelho roubado devolvia o dono ao ponto em
// que um token sozinho, sem passo a mais, cadastra outro aparelho.
func TestRevokedDevicesStillRequireStepUp(t *testing.T) {
	s := newHarness().service(t)
	first := enrollNew(t, s, caller("u1", "J1"), p256())
	if err := s.Revoke("admin", first.DeviceID, "r1"); err != nil {
		t.Fatal(err)
	}
	_, err := tryEnroll(s, caller("u1", "J2"), p256())
	expect(t, StepUpRequired, err)
	enrollNew(t, s, steppedUp("u1", "J3"), p256())
}

// Com WithFirstDeviceStepUp, a primeira matrícula do usuário também exige o passo a mais.
func TestFirstDeviceStepUpWhenConfigured(t *testing.T) {
	h := newHarness()
	h.config = h.config.WithFirstDeviceStepUp(true)
	s := h.service(t)
	_, err := tryEnroll(s, caller("u1", "J1"), p256())
	expect(t, StepUpRequired, err)
	enrollNew(t, s, steppedUp("u1", "J2"), p256())
}

func TestOtherUsersDoNotCountForStepUp(t *testing.T) {
	s := newHarness().service(t)
	enrollNew(t, s, caller("u1", "J1"), p256())
	enrollNew(t, s, caller("u2", "J2"), p256())
}

func TestHardwareKeyAlreadyRegisteredIsRefused(t *testing.T) { // BK-A34
	s := newHarness().service(t)
	k := p256()
	enrollNew(t, s, caller("u1", "J1"), k)
	_, err := tryEnroll(s, steppedUp("u1", "J2"), k)
	expect(t, KeyReused, err)
}

func TestDPoPKeyAlreadyBoundToADeviceIsRefused(t *testing.T) {
	s := newHarness().service(t)
	enrollNew(t, s, caller("u1", "J1"), p256())
	_, err := tryEnroll(s, steppedUp("u1", "J1"), p256())
	expect(t, JKTAlreadyBound, err)
}

func TestIssuerOutageWritesNothing(t *testing.T) {
	h := newHarness()
	h.issuer.down = true
	_, err := tryEnroll(h.service(t), caller("u1", "J1"), p256())
	expect(t, IssuanceFailed, err)
	if len(h.registry.All()) != 0 {
		t.Error("escreveu")
	}
}

func TestEnrollmentIsAuditedWithoutSecrets(t *testing.T) {
	h := newHarness()
	r := enrollNew(t, h.service(t), caller("u1", "J1"), p256())
	es := h.audit.Entries()
	e := es[len(es)-1]
	if e.Action != "enroll" || e.Actor != "u1" || e.DeviceID != r.DeviceID || e.RequestID != "req-J1" || len(e.Before) != 0 || e.After["state"] != "active" {
		t.Errorf("%+v", e)
	}
	all := ""
	for _, x := range es {
		all += x.String()
	}
	if strings.Contains(all, base64.RawURLEncoding.EncodeToString(r.Certificate.DER)) {
		t.Error("certificado na auditoria")
	}
}

func TestCallerNeedsSubjectAndJKT(t *testing.T) {
	s := newHarness().service(t)
	if _, err := s.NewChallenge(Caller{Subject: "", JKT: "J1", RequestID: "r"}); err == nil {
		t.Error("sub vazio")
	}
	if _, err := s.NewChallenge(Caller{Subject: "u1", JKT: "", RequestID: "r"}); err == nil {
		t.Error("jkt vazio")
	}
}
