// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/der"
)

// Apoio aos testes: relógio ajustável, CSR P-256, emissor e atestação falsos.

var t0 = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

type mutableClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *mutableClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *mutableClock) advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

func p256() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func spkiOf(k *ecdsa.PrivateKey) []byte {
	b, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		panic(err)
	}
	return b
}

func spkiS256(k *ecdsa.PrivateKey) string {
	h := sha256.Sum256(spkiOf(k))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func hx(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// csrSpec são as opções do CSR de teste; o padrão é o formato BK-M4.
type csrSpec struct {
	keys             *ecdsa.PrivateKey
	commonName       *string
	subject          []byte
	attributes       []byte
	algorithm        []byte
	version          []byte
	corruptSignature bool
	signWith         *ecdsa.PrivateKey
	trailing         []byte
	spki             []byte
}

func newSpec() *csrSpec {
	return &csrSpec{keys: p256(), attributes: hx("A000"), algorithm: hx("06082A8648CE3D040302"), version: hx("020100")}
}

func csrOf(k *ecdsa.PrivateKey) []byte { s := newSpec(); s.keys = k; return s.build() }

func (s *csrSpec) build() []byte {
	spki := s.spki
	if spki == nil {
		spki = spkiOf(s.keys)
	}
	subject := s.subject
	if subject == nil {
		if s.commonName == nil {
			subject = der.Seq()
		} else {
			subject = der.Seq(der.SetOf(der.Seq(hx("0603550403"), der.UTF8(*s.commonName))))
		}
	}
	info := der.Seq(s.version, subject, spki, s.attributes)
	key := s.keys
	if s.signWith != nil {
		key = s.signWith
	}
	h := sha256.Sum256(info)
	sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
	if err != nil {
		panic(err)
	}
	if s.corruptSignature {
		sig[len(sig)-1] ^= 1
	}
	out := der.Seq(info, der.Seq(s.algorithm), der.Bits(sig))
	return append(out, s.trailing...)
}

func named(cn string) *csrSpec { s := newSpec(); s.commonName = &cn; return s }

// fakeIssuer guarda pedidos e revogações; o "certificado" é um DER fictício e único.
type fakeIssuer struct {
	mu         sync.Mutex
	issued     []IssuanceRequest
	revoked    []string
	causes     []RevocationCause
	caNotAfter time.Time
	down       bool
	serial     int
}

func (f *fakeIssuer) Issue(r IssuanceRequest) (*IssuedCertificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errors.New("CA indisponível")
	}
	f.issued = append(f.issued, r)
	s := fmt.Sprintf("%x", f.serial)
	f.serial++
	h := s
	if len(h)%2 == 1 {
		h = "0" + h
	}
	d := der.Seq(der.TLV(der.Integer, hx(h)), der.Octets(r.SPKIDER), der.UTF8(r.SANURI))
	return &IssuedCertificate{DER: d, Chain: [][]byte{der.Seq(hx("0101FF"))}, Serial: s, NotBefore: r.NotBefore, NotAfter: r.NotAfter}, nil
}

func (f *fakeIssuer) Revoke(serial string, cause RevocationCause) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errors.New("CA indisponível")
	}
	f.revoked = append(f.revoked, serial)
	f.causes = append(f.causes, cause)
	return nil
}

func (f *fakeIssuer) IssuingCANotAfter() (time.Time, error) { return f.caNotAfter, nil }

// fakeAttestation: formato test, dado = SHA-256(desafio ‖ CSR), o valor que a BK-A18 manda cobrir.
type fakeAttestation struct {
	mu    sync.Mutex
	calls int
}

func (a *fakeAttestation) Verify(e AttestationEvidence, challenge []byte, csr *Pkcs10Request) (AttestationLevel, error) {
	a.mu.Lock()
	a.calls++
	a.mu.Unlock()
	if e.Format != "test" {
		return "", errors.New("formato desconhecido")
	}
	if subtle.ConstantTimeCompare(e.Data, BindingHash(challenge, csr)) != 1 {
		return "", errors.New("não cobre desafio e CSR")
	}
	return Attested, nil
}

func b64url(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func attest(challenge string, csrDER []byte) *AttestationEvidence {
	h := sha256.New()
	h.Write(b64url(challenge))
	h.Write(csrDER)
	return &AttestationEvidence{Format: "test", Data: h.Sum(nil)}
}

type recordingNotifier struct {
	mu       sync.Mutex
	messages []string
}

func (n *recordingNotifier) NewDevice(subject, newDeviceID string, others []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.messages = append(n.messages, "new:"+subject+":"+newDeviceID+":["+strings.Join(others, ", ")+"]")
}

func (n *recordingNotifier) Revoked(subject, deviceID string, jkts []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.messages = append(n.messages, "revoked:"+subject+":"+deviceID+":["+strings.Join(jkts, ", ")+"]")
}

// harness monta o serviço com peças em memória.
type harness struct {
	clock       *mutableClock
	issuer      *fakeIssuer
	attestation *fakeAttestation
	installed   *fakeInstalled
	registry    *InMemoryDeviceRegistry
	audit       *InMemoryAuditLog
	challenges  *InMemoryChallengeStore
	notifier    *recordingNotifier
	config      EnrollmentConfig
}

func newHarness() *harness {
	return &harness{clock: &mutableClock{now: t0}, issuer: &fakeIssuer{caNotAfter: t0.Add(365 * 24 * time.Hour), serial: 0x1000},
		attestation: &fakeAttestation{}, installed: &fakeInstalled{}, registry: NewInMemoryDeviceRegistry(), audit: &InMemoryAuditLog{},
		challenges: NewInMemoryChallengeStore(), notifier: &recordingNotifier{}, config: DefaultEnrollmentConfig()}
}

func (h *harness) service(t *testing.T) *EnrollmentService {
	t.Helper()
	s, err := NewEnrollmentService(Deps{Config: h.config, Clock: h.clock.Now, Random: rand.Reader, Challenges: h.challenges,
		Attestation: h.attestation, InstalledKey: h.installed, Issuer: h.issuer, Registry: h.registry, Audit: h.audit, Notifier: h.notifier})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func caller(sub, jkt string) Caller { return Caller{Subject: sub, JKT: jkt, RequestID: "req-" + jkt} }
func steppedUp(sub, jkt string) Caller {
	return Caller{Subject: sub, JKT: jkt, StepUp: true, RequestID: "req-" + jkt}
}

func expect(t *testing.T, want Reason, err error) {
	t.Helper()
	var e *EnrollmentError
	if !errors.As(err, &e) || e.Reason != want {
		t.Fatalf("esperava %s, veio %v", want, err)
	}
}

func enrollNew(t *testing.T, s *EnrollmentService, c Caller, k *ecdsa.PrivateKey) *EnrollmentResult {
	t.Helper()
	r, err := tryEnroll(s, c, k)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func tryEnroll(s *EnrollmentService, c Caller, k *ecdsa.PrivateKey) (*EnrollmentResult, error) {
	ch, err := s.NewChallenge(c)
	if err != nil {
		return nil, err
	}
	d := csrOf(k)
	return s.Enroll(c, ch.Value, d, attest(ch.Value, d))
}

func (h *harness) device(t *testing.T, id string) RegisteredDevice {
	t.Helper()
	d, err := h.registry.ByID(id)
	if err != nil || d == nil {
		t.Fatalf("aparelho %s: %v", id, err)
	}
	return *d
}
