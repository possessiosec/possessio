// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
	"time"
)

// Deps são as peças do serviço. Random nil usa crypto/rand; Notifier nil não avisa ninguém; Tx nil escreve
// direto (cadastro em memória); InstalledKey nil desliga a atestação depois da matrícula.
type Deps struct {
	Config       EnrollmentConfig
	Clock        func() time.Time
	Random       io.Reader
	Challenges   ChallengeStore
	Attestation  AttestationVerifier
	InstalledKey InstalledKeyAttestationVerifier
	Issuer       CertificateIssuer
	Registry     DeviceRegistry
	Audit        AuditLog
	Notifier     DeviceNotifier
	Tx           Transactions
}

// EnrollmentService é a matrícula e o único escritor do cadastro. As escritas são serializadas nesta
// instância; com várias instâncias, o Replace otimista impede que duas escritas se sobreponham.
type EnrollmentService struct {
	d  Deps
	mu sync.Mutex
}

type directTx struct {
	r DeviceRegistry
	a AuditLog
}

func (t directTx) Run(work func(DeviceRegistry, AuditLog) error) error { return work(t.r, t.a) }

// NewEnrollmentService confere as dependências obrigatórias.
func NewEnrollmentService(d Deps) (*EnrollmentService, error) {
	if d.Clock == nil || d.Challenges == nil || d.Attestation == nil || d.Issuer == nil || d.Registry == nil || d.Audit == nil {
		return nil, errors.New("enroll: dependências obrigatórias faltando")
	}
	cfg, err := d.Config.validate()
	if err != nil {
		return nil, err
	}
	d.Config = cfg
	if d.Random == nil {
		d.Random = rand.Reader
	}
	if d.Tx == nil {
		d.Tx = directTx{d.Registry, d.Audit}
	}
	return &EnrollmentService{d: d}, nil
}

var b64 = base64.RawURLEncoding

// androidKeyFormat é o formato em que a chave atestada tem de ser a própria chave mTLS (BK-A18).
const androidKeyFormat = "android-key"

// NewChallenge é o desafio de uso único ligado ao jkt de quem pediu (BK-A11).
func (s *EnrollmentService) NewChallenge(c Caller) (Challenge, error) {
	if err := c.valid(); err != nil {
		return Challenge{}, err
	}
	b := make([]byte, 32)
	if _, err := io.ReadFull(s.d.Random, b); err != nil {
		return Challenge{}, err
	}
	ch := Challenge{Value: b64.EncodeToString(b), JKT: c.JKT, ExpiresAt: s.d.Clock().Add(s.d.Config.challengeTTL)}
	if err := s.d.Challenges.Put(ch); err != nil {
		return Challenge{}, unavailable(err)
	}
	return ch, nil
}

// takeChallenge consome o desafio (a primeira tentativa o gasta, com sucesso ou não) e confere prazo e jkt.
func (s *EnrollmentService) takeChallenge(c Caller, value string, now time.Time) (*Challenge, error) {
	ch, err := s.d.Challenges.Take(value)
	if err != nil {
		return nil, unavailable(err)
	}
	if ch == nil {
		return nil, refuse(ChallengeUnknown)
	}
	if !now.Before(ch.ExpiresAt) {
		return nil, refuse(ChallengeExpired)
	}
	if ch.JKT != c.JKT {
		return nil, refuse(ChallengeKeyMismatch)
	}
	return ch, nil
}

// Enroll é a primeira matrícula (BK-A10..A13, A15, A16, A18). evidence nil quando o app não tem como atestar.
func (s *EnrollmentService) Enroll(c Caller, challenge string, csrDER []byte, evidence *AttestationEvidence) (*EnrollmentResult, error) {
	return s.enroll(c, challenge, csrDER, evidence, "")
}

// EnrollPendingAttestation é a matrícula de um app que só consegue atestar a chave mTLS depois de instalar o
// certificado (App Attest no iOS). O certificado sai, mas o aparelho fica pending_attestation, inativo no gate,
// até CompleteAttestation; no fim do prazo (AttestationWindow) Sweep o revoga. format precisa estar em
// DeferredFormats e o serviço precisa de um InstalledKeyAttestationVerifier.
func (s *EnrollmentService) EnrollPendingAttestation(c Caller, challenge string, csrDER []byte, format string) (*EnrollmentResult, error) {
	if format == "" || !slices.Contains(s.d.Config.deferredFormats, format) || s.d.InstalledKey == nil {
		// o desafio é gasto mesmo assim (BK-A11)
		_, _ = s.d.Challenges.Take(challenge)
		return nil, refuse(AttestationRequired)
	}
	return s.enroll(c, challenge, csrDER, nil, format)
}

func (s *EnrollmentService) enroll(c Caller, challenge string, csrDER []byte, evidence *AttestationEvidence, deferred string) (*EnrollmentResult, error) {
	if err := c.valid(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out *EnrollmentResult
	var others []string
	err := s.d.Tx.Run(func(reg DeviceRegistry, audit AuditLog) error {
		now := s.d.Clock()
		ch, err := s.takeChallenge(c, challenge, now)
		if err != nil {
			return err
		}
		csr, err := ParsePkcs10(csrDER)
		if err != nil {
			return err
		}
		if csr.HasCommonName {
			return refuse(BadCSR) // ainda não há device_id (BK-A34)
		}
		if used, err := reg.KeyUsed(csr.SPKIS256); err != nil {
			return unavailable(err)
		} else if used {
			return refuse(KeyReused)
		}
		if d, err := reg.ByJKT(c.JKT); err != nil {
			return unavailable(err)
		} else if d != nil {
			return refuse(JKTAlreadyBound)
		}
		level := Unattested
		switch {
		case deferred != "":
		case evidence == nil:
			if !s.d.Config.allowUnattested {
				return refuse(AttestationRequired)
			}
		default:
			raw, err := b64.DecodeString(ch.Value)
			if err != nil {
				return refuseBy(AttestationInvalid, err)
			}
			if level, err = s.d.Attestation.Verify(*evidence, raw, csr); err != nil || level == "" {
				return refuseBy(AttestationInvalid, err)
			}
		}
		devices, err := reg.BySubject(c.Subject)
		if err != nil {
			return unavailable(err)
		}
		others = nil
		for _, d := range devices {
			if d.State != Revoked {
				others = append(others, d.DeviceID)
			}
		}
		// Quem já teve aparelho precisa do passo a mais, mesmo que todos tenham sido revogados: revogar o aparelho
		// roubado não pode devolver o dono ao ponto em que um token sozinho cadastra outro (BK-A15, BK-X3).
		if (len(devices) > 0 || s.d.Config.firstDeviceStepUp) && !c.StepUp {
			return refuse(StepUpRequired)
		}
		id, err := s.newDeviceID()
		if err != nil {
			return err
		}
		cert, err := s.issue(csr, id, level, now)
		if err != nil {
			return err
		}
		state, due := Active, time.Time{}
		if deferred != "" {
			state, due = PendingAttestation, now.Add(s.d.Config.attestationWindow)
		}
		d := RegisteredDevice{DeviceID: id, Subject: c.Subject, CurrentJKT: c.JKT, Serial: cert.Serial, X5tS256: cert.X5tS256(),
			SPKIS256: csr.SPKIS256, AttestationLevel: level, State: state, CreatedAt: now, UpdatedAt: now, AttestationDueAt: due}
		if err := reg.Insert(d); err != nil {
			return unavailable(err)
		}
		if err := audit.Append(AuditEntry{At: now, Actor: c.Subject, Action: "enroll", DeviceID: id, After: d.AuditView(), RequestID: c.RequestID}); err != nil {
			return unavailable(err)
		}
		out = &EnrollmentResult{DeviceID: id, Certificate: cert, RenewAfter: renewAfter(cert.NotBefore, cert.NotAfter), AttestationLevel: level,
			AttestationDueAt: due}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(others) > 0 {
		s.quietly(func(n DeviceNotifier) { n.NewDevice(c.Subject, out.DeviceID, others) })
	}
	return out, nil
}

// CompleteAttestation recebe a atestação da chave mTLS de um aparelho pending_attestation. O app apresenta o
// certificado no mTLS (presentedX5t, de fonte confiável) e o proof DPoP da sessão; o desafio é de uso único e
// da mesma sessão. O servidor recalcula o clientDataHash com o desafio, o jkt e o SPKI registrado da chave
// mTLS (BK-B8, BK-B15) e o verificador da plataforma confere a evidência contra ele. Aceita, o aparelho vira
// active e attested; recusada, a recusa é auditada e o aparelho continua pendente até o prazo.
func (s *EnrollmentService) CompleteAttestation(c Caller, presentedX5t, challenge string, e InstalledKeyEvidence) (*RegisteredDevice, error) {
	if err := c.valid(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.d.Clock()
	var d *RegisteredDevice
	var hash []byte
	err := s.d.Tx.Run(func(reg DeviceRegistry, _ AuditLog) error {
		if _, err := s.takeChallenge(c, challenge, now); err != nil {
			return err
		}
		if presentedX5t == "" {
			return refuse(CertificateRequired)
		}
		var err error
		if d, err = reg.ByX5t(presentedX5t); err != nil {
			return unavailable(err)
		}
		switch {
		case d == nil:
			return refuse(DeviceUnknown)
		case d.State != PendingAttestation:
			return refuse(AttestationNotPending)
		case d.Subject != c.Subject:
			return refuse(UserMismatch)
		case !slices.Contains(d.JKTs(), c.JKT):
			return refuse(KeyNotRegistered)
		case !now.Before(d.AttestationDueAt):
			return refuse(AttestationExpired)
		case s.d.InstalledKey == nil:
			return refuse(AttestationRequired)
		}
		// Na Key Attestation a chave atestada é a própria chave mTLS, e o Keystore fixa o desafio ao criá-la, quando o
		// SPKI ainda não existe: o hash leva "-" (BK-B8) e o SPKI é conferido na folha da cadeia, logo abaixo.
		spki := d.SPKIS256
		if e.Format == androidKeyFormat {
			spki = "-"
		}
		hash, err = ClientDataHash(challenge, c.JKT, spki)
		if err != nil {
			return refuseBy(AttestationInvalid, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	res, verr := s.d.InstalledKey.VerifyInstalledKey(e, hash, now)
	if verr == nil && res.Level != Attested {
		verr = errors.New("nível não atestado")
	}
	if verr == nil && e.Format == androidKeyFormat && res.AttestedSPKI == nil {
		verr = errors.New("a atestação não diz qual chave foi atestada")
	}
	if verr == nil && res.AttestedSPKI != nil {
		h := sha256.Sum256(res.AttestedSPKI)
		if b64.EncodeToString(h[:]) != d.SPKIS256 {
			verr = errors.New("a chave atestada não é a chave mTLS do aparelho")
		}
	}
	if verr != nil {
		after := map[string]string{"format": e.Format, "state": string(d.State)}
		if err := s.d.Tx.Run(func(_ DeviceRegistry, audit AuditLog) error {
			return audit.Append(AuditEntry{At: now, Actor: c.Subject, Action: "attestation_refused", DeviceID: d.DeviceID, After: after, RequestID: c.RequestID})
		}); err != nil {
			return nil, unavailable(err)
		}
		return nil, refuseBy(AttestationInvalid, verr)
	}
	var after RegisteredDevice
	err = s.d.Tx.Run(func(reg DeviceRegistry, audit AuditLog) error {
		after = d.withState(Active, now)
		after.AttestationLevel, after.AttestationDueAt = Attested, time.Time{}
		if err := reg.Replace(*d, after); err != nil {
			return unavailable(err)
		}
		return unavailable(audit.Append(AuditEntry{At: now, Actor: c.Subject, Action: "attest", DeviceID: d.DeviceID, Before: d.AuditView(),
			After: after.AuditView(), RequestID: c.RequestID}))
	})
	if err != nil {
		return nil, err
	}
	return &after, nil
}

// Renew é a renovação (BK-A14): chave nova, certificado atual no mTLS, proof DPoP da sessão. O certificado
// anterior é revogado por Sweep depois da carência. presentedX5t vem de fonte confiável (XFCC saneado ou
// asserção assinada da borda); vazio se não houve certificado.
func (s *EnrollmentService) Renew(c Caller, presentedX5t string, csrDER []byte) (*EnrollmentResult, error) {
	if err := c.valid(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out *EnrollmentResult
	err := s.d.Tx.Run(func(reg DeviceRegistry, audit AuditLog) error {
		now := s.d.Clock()
		d, err := deviceForCertificate(reg, c, presentedX5t)
		if err != nil {
			return err
		}
		if !slices.Contains(d.JKTs(), c.JKT) {
			return refuse(KeyNotRegistered)
		}
		csr, err := ParsePkcs10(csrDER)
		if err != nil {
			return err
		}
		if csr.HasCommonName && csr.CommonName != d.DeviceID {
			return refuse(BadCSR)
		}
		if used, err := reg.KeyUsed(csr.SPKIS256); err != nil {
			return unavailable(err)
		} else if used {
			return refuse(KeyReused)
		}
		cert, err := s.issue(csr, d.DeviceID, d.AttestationLevel, now)
		if err != nil {
			return err
		}
		pending := append(slices.Clone(d.PendingRevocations), PendingRevocation{d.Serial, now.Add(s.d.Config.renewalGrace), Superseded})
		after := d.withCertificate(cert.Serial, cert.X5tS256(), csr.SPKIS256, pending, now)
		if err := reg.Replace(*d, after); err != nil {
			return unavailable(err)
		}
		if err := audit.Append(AuditEntry{At: now, Actor: c.Subject, Action: "renew", DeviceID: d.DeviceID, Before: d.AuditView(),
			After: after.AuditView(), RequestID: c.RequestID}); err != nil {
			return unavailable(err)
		}
		out = &EnrollmentResult{DeviceID: d.DeviceID, Certificate: cert, RenewAfter: renewAfter(cert.NotBefore, cert.NotAfter), AttestationLevel: d.AttestationLevel}
		return nil
	})
	return out, err
}

// Rebind é a nova sessão no mesmo aparelho (BK-A19): o certificado atual prova o aparelho, o proof DPoP prova
// a chave nova. A nova vira a atual e a atual vira a anterior.
func (s *EnrollmentService) Rebind(c Caller, presentedX5t string) (*RegisteredDevice, error) {
	if err := c.valid(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out RegisteredDevice
	err := s.d.Tx.Run(func(reg DeviceRegistry, audit AuditLog) error {
		now := s.d.Clock()
		d, err := deviceForCertificate(reg, c, presentedX5t)
		if err != nil {
			return err
		}
		if d.CurrentJKT == c.JKT {
			out = *d
			return nil
		}
		if holder, err := reg.ByJKT(c.JKT); err != nil {
			return unavailable(err)
		} else if holder != nil && holder.DeviceID != d.DeviceID {
			return refuse(JKTAlreadyBound)
		}
		out = d.withJKT(c.JKT, now)
		if err := reg.Replace(*d, out); err != nil {
			return unavailable(err)
		}
		return unavailable(audit.Append(AuditEntry{At: now, Actor: c.Subject, Action: "rebind", DeviceID: d.DeviceID, Before: d.AuditView(),
			After: out.AuditView(), RequestID: c.RequestID}))
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Suspend — o certificado continua válido no TLS, mas o vínculo no gate recusa (BK-A31). Idempotente, como Resume.
func (s *EnrollmentService) Suspend(actor, deviceID, requestID string) error {
	return s.transition(actor, deviceID, requestID, Active, Suspended, "suspend")
}

// Resume volta de suspended para active.
func (s *EnrollmentService) Resume(actor, deviceID, requestID string) error {
	return s.transition(actor, deviceID, requestID, Suspended, Active, "resume")
}

func (s *EnrollmentService) transition(actor, deviceID, requestID string, from, to DeviceState, action string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d.Tx.Run(func(reg DeviceRegistry, audit AuditLog) error {
		now := s.d.Clock()
		d, err := reg.ByID(deviceID)
		if err != nil {
			return unavailable(err)
		}
		if d == nil {
			return refuse(DeviceUnknown)
		}
		if d.State == to {
			return nil // já está assim: sem escrita e sem linha nova na auditoria
		}
		if d.State != from {
			return refuse(DeviceNotActive)
		}
		after := d.withState(to, now)
		if err := reg.Replace(*d, after); err != nil {
			return unavailable(err)
		}
		return unavailable(audit.Append(AuditEntry{At: now, Actor: actor, Action: action, DeviceID: deviceID, Before: d.AuditView(),
			After: after.AuditView(), RequestID: requestID}))
	})
}

// Revoke revoga o aparelho (S5): estado revoked primeiro, depois a CA revoga o certificado atual e os
// anteriores em carência. Se a CA falhar, o cadastro já recusa e Sweep termina. Idempotente; revogado não volta.
func (s *EnrollmentService) Revoke(actor, deviceID, requestID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.d.Clock()
	var before, after *RegisteredDevice
	err := s.d.Tx.Run(func(reg DeviceRegistry, audit AuditLog) error {
		d, err := reg.ByID(deviceID)
		if err != nil {
			return unavailable(err)
		}
		if d == nil {
			return refuse(DeviceUnknown)
		}
		if d.State == Revoked {
			return nil
		}
		r := s.revokedNow(*d, now, DeviceRevokedCause)
		if err := reg.Replace(*d, r); err != nil {
			return unavailable(err)
		}
		if err := audit.Append(AuditEntry{At: now, Actor: actor, Action: "revoke", DeviceID: deviceID, Before: d.AuditView(),
			After: r.AuditView(), RequestID: requestID}); err != nil {
			return unavailable(err)
		}
		before, after = d, &r
		return nil
	})
	if err != nil || after == nil {
		return err
	}
	s.quietly(func(n DeviceNotifier) { n.Revoked(before.Subject, deviceID, before.JKTs()) })
	s.revokeDue(*after, now, actor, requestID)
	return nil
}

// revokedNow é o registro revogado, com o certificado atual e os em carência para revogar agora.
func (s *EnrollmentService) revokedNow(d RegisteredDevice, now time.Time, cause RevocationCause) RegisteredDevice {
	due := []PendingRevocation{{d.Serial, now, cause}}
	for _, p := range d.PendingRevocations {
		due = append(due, PendingRevocation{p.Serial, now, cause})
	}
	r := d.withState(Revoked, now).withPending(due, now)
	r.AttestationDueAt = time.Time{}
	return r
}

// Sweep revoga os aparelhos cujo prazo de atestação acabou e revoga na CA os certificados cuja carência
// acabou. Chame periodicamente (por exemplo, a cada minuto). Devolve quantos certificados revogou agora.
func (s *EnrollmentService) Sweep() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.d.Clock()
	n := 0
	if late, err := s.d.Registry.WithPendingAttestation(); err == nil {
		for _, d := range late {
			if now.Before(d.AttestationDueAt) {
				continue
			}
			var r RegisteredDevice
			err := s.d.Tx.Run(func(reg DeviceRegistry, audit AuditLog) error {
				r = s.revokedNow(d, now, AttestationMissing)
				if err := reg.Replace(d, r); err != nil {
					return unavailable(err)
				}
				return unavailable(audit.Append(AuditEntry{At: now, Actor: "possessio-enroll", Action: "attestation_expired", DeviceID: d.DeviceID,
					Before: d.AuditView(), After: r.AuditView()}))
			})
			if err != nil {
				continue // a próxima varredura tenta de novo
			}
			s.quietly(func(nt DeviceNotifier) { nt.Revoked(d.Subject, d.DeviceID, d.JKTs()) })
			n += s.revokeDue(r, now, "possessio-enroll", "")
		}
	}
	if pending, err := s.d.Registry.WithPendingRevocations(); err == nil {
		for _, d := range pending {
			n += s.revokeDue(d, now, "possessio-enroll", "")
		}
	}
	return n
}

func (s *EnrollmentService) revokeDue(d RegisteredDevice, now time.Time, actor, requestID string) int {
	var left []PendingRevocation
	var revoked []string
	for _, p := range d.PendingRevocations {
		if p.DueAt.After(now) {
			left = append(left, p)
			continue
		}
		if err := s.d.Issuer.Revoke(p.Serial, p.Cause); err != nil {
			left = append(left, p) // tenta de novo na próxima varredura
			continue
		}
		revoked = append(revoked, p.Serial)
	}
	if len(revoked) == 0 {
		return 0
	}
	// a CA já revogou (revogar de novo é idempotente); auditoria e pendências saem juntas
	err := s.d.Tx.Run(func(reg DeviceRegistry, audit AuditLog) error {
		for _, serial := range revoked {
			if err := audit.Append(AuditEntry{At: now, Actor: actor, Action: "certificate_revoked", DeviceID: d.DeviceID,
				After: map[string]string{"serial": serial}, RequestID: requestID}); err != nil {
				return unavailable(err)
			}
		}
		return unavailable(reg.Replace(d, d.withPending(left, now)))
	})
	if err != nil {
		return 0 // a próxima varredura revoga de novo e grava
	}
	return len(revoked)
}

func deviceForCertificate(reg DeviceRegistry, c Caller, presentedX5t string) (*RegisteredDevice, error) {
	if presentedX5t == "" {
		return nil, refuse(CertificateRequired)
	}
	d, err := reg.ByX5t(presentedX5t)
	if err != nil {
		return nil, unavailable(err)
	}
	if d == nil {
		return nil, refuse(DeviceUnknown)
	}
	if d.State != Active {
		return nil, refuse(DeviceNotActive)
	}
	if d.Subject != c.Subject {
		return nil, refuse(UserMismatch)
	}
	return d, nil
}

func (s *EnrollmentService) issue(csr *Pkcs10Request, deviceID string, level AttestationLevel, at time.Time) (*IssuedCertificate, error) {
	now := at.Truncate(time.Second) // X.509 guarda segundos
	caEnd, err := s.d.Issuer.IssuingCANotAfter()
	if err != nil {
		return nil, refuseBy(IssuanceFailed, err)
	}
	r, err := s.randomFloat()
	if err != nil {
		return nil, refuseBy(IssuanceFailed, err)
	}
	notAfter := now.Add(jitteredLifetime(s.d.Config.validity, s.d.Config.jitter, r))
	if notAfter.After(caEnd) {
		notAfter = caEnd
	}
	if notAfter.Sub(now) < s.d.Config.minimumValidity {
		return nil, refuse(CAExpiresTooSoon)
	}
	cert, err := s.d.Issuer.Issue(IssuanceRequest{CSRDER: slices.Clone(csr.DER), SPKIDER: slices.Clone(csr.SPKIDER), DeviceID: deviceID,
		SANURI: s.d.Config.deviceURIPrefix + deviceID, NotBefore: now, NotAfter: notAfter, AttestationLevel: level})
	if err != nil {
		return nil, refuseBy(IssuanceFailed, err)
	}
	if cert == nil || cert.NotAfter.After(caEnd) || cert.Serial == "" {
		return nil, refuse(IssuanceFailed)
	}
	return cert, nil
}

// randomFloat é uniforme em [0, 1), com 53 bits (os 53 bits altos de um uint64 aleatório).
func (s *EnrollmentService) randomFloat() (float64, error) {
	var b [8]byte
	if _, err := io.ReadFull(s.d.Random, b[:]); err != nil {
		return 0, err
	}
	return float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53), nil
}

// jitteredLifetime é a validade nominal com variação uniforme de ± jitter (BK-A13), em segundos, arredondada
// arredondado com o meio para cima, nunca abaixo de 1 s.
func jitteredLifetime(validity time.Duration, jitter, r float64) time.Duration {
	secs := float64(int64(validity / time.Second))
	x := secs * (1 + (r*2-1)*jitter)
	f := math.Floor(x)
	if x-f >= 0.5 {
		f++
	}
	return time.Duration(max(1, int64(f))) * time.Second
}

// renewAfter são dois terços da validade efetiva (BK-A35).
func renewAfter(notBefore, notAfter time.Time) time.Time {
	return notBefore.Add(notAfter.Sub(notBefore) * 2 / 3)
}

// deviceIDFrom são 16 bytes em base64url: 22 caracteres de A-Z a-z 0-9 _ -. O último só leva 2 bits (A, Q, g
// ou w), então nunca sai só de dígitos (BK-A16).
func deviceIDFrom(b []byte) string { return b64.EncodeToString(b) }

func (s *EnrollmentService) newDeviceID() (string, error) {
	b := make([]byte, 16)
	if _, err := io.ReadFull(s.d.Random, b); err != nil {
		return "", err
	}
	return deviceIDFrom(b), nil
}

// quietly chama o notificador; aviso é melhor esforço, a escrita já foi feita e auditada.
func (s *EnrollmentService) quietly(f func(DeviceNotifier)) {
	if s.d.Notifier == nil {
		return
	}
	defer func() { _ = recover() }()
	f(s.d.Notifier)
}
