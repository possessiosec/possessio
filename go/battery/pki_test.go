// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package battery

// Bateria da PKI (go/pki, go/pki/pkitest, go/internal/der) e da matrícula (go/enroll): CSR forjado, DER
// malformado, CA que foge do perfil, CRL com IDP, cRLNumber, signer opaco errado (ST-192), desafio reusado,
// vencido ou de outro usuário, atestação depois da matrícula que nunca chega (ST-190) e aparelho revogado.
// Tudo contra o código real; só a CA (pkitest.InMemoryIssuer) e os verificadores de atestação são dublês.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/enroll"
	"possessiosec.com/possessio/go/internal/der"
	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
	"possessiosec.com/possessio/go/server"
)

// ---- auxiliares da PKI ----

const (
	pkiDeviceID   = "dev_Battery_0001A"
	pkiOtherID    = "dev_Victim_00002B"
	pkiOIDExtReq  = "1.2.840.113549.1.9.14"
	pkiOIDIDP     = "2.5.29.28"
	pkiOIDAKI     = "2.5.29.35"
	pkiOIDCRLNum  = "2.5.29.20"
	pkiOIDSHA256E = "1.2.840.10045.4.3.2"
	pkiOIDSHA1E   = "1.2.840.10045.4.1"
)

func pkiNow() time.Time { return time.Now().UTC().Truncate(time.Second) }

func pkiP256() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func pkiSPKI(pub crypto.PublicKey) []byte {
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return b
}

// pkiCSRSpec monta um CSR P-256 campo a campo; o padrão é o formato BK-M4 (subject vazio, [0] vazio).
type pkiCSRSpec struct {
	key      *ecdsa.PrivateKey
	signWith *ecdsa.PrivateKey
	version  []byte
	subject  []byte
	attrs    []byte
	alg      []byte
	sig      func([]byte) []byte // transforma a assinatura DER
}

func pkiSpec(k *ecdsa.PrivateKey) *pkiCSRSpec {
	return &pkiCSRSpec{key: k, version: der.IntN(0), subject: der.Seq(), attrs: der.Context(0, true, nil),
		alg: der.Seq(der.OID(pkiOIDSHA256E))}
}

func (s *pkiCSRSpec) build() []byte {
	info := der.Seq(s.version, s.subject, pkiSPKI(&s.key.PublicKey), s.attrs)
	signer := s.key
	if s.signWith != nil {
		signer = s.signWith
	}
	h := sha256.Sum256(info)
	sig, err := ecdsa.SignASN1(rand.Reader, signer, h[:])
	if err != nil {
		panic(err)
	}
	if s.sig != nil {
		sig = s.sig(sig)
	}
	return der.Seq(info, s.alg, der.Bits(sig))
}

func pkiCSR(k *ecdsa.PrivateKey) []byte { return pkiSpec(k).build() }

func pkiCN(cn string) []byte {
	return der.Seq(der.SetOf(der.Seq(der.OID("2.5.4.3"), der.UTF8(cn))))
}

// pkiBothRefuse passa o CSR pelos dois leitores reais: pki.ParseCSR e enroll.ParsePkcs10.
func pkiBothRefuse(csr []byte) (string, bool) {
	_, e1 := pki.ParseCSR(csr)
	_, e2 := enroll.ParsePkcs10(csr)
	got := fmt.Sprintf("pki.ParseCSR=%s enroll.ParsePkcs10=%s", pkiErr(e1), enrReason(e2))
	return got, errors.Is(e1, pki.ErrBadCSR) && enrReason(e2) == string(enroll.BadCSR)
}

func pkiErr(err error) string {
	if err == nil {
		return "aceito"
	}
	return err.Error()
}

// pkiIssue emite pelo CheckedIssuer real sobre uma CA de teste que pode fugir do perfil (tamper).
func pkiIssue(tamper func(*pkitest.CertBuilder) *pkitest.CertBuilder, deviceID string, life time.Duration) (*pki.IssuedCertificate, *pkitest.InMemoryIssuer, *ecdsa.PrivateKey, error) {
	now := pkiNow()
	clock := func() time.Time { return now }
	h := pkitest.NewHierarchy(now, 400*24*time.Hour)
	ca := pkitest.NewInMemoryIssuer(h.Current, clock, tamper)
	ci := pki.NewCheckedIssuer(ca, pki.DefaultDeviceProfile(), clock)
	k := pkiP256()
	v, err := pki.NewValidity(now, now.Add(life))
	if err != nil {
		panic(err)
	}
	out, err := ci.Issue(pkitest.CSR(k, deviceID), deviceID, v)
	return out, ca, k, err
}

func pkiIssueReason(err error) string {
	var e *pki.IssuanceError
	if errors.As(err, &e) {
		return string(e.Reason) + " (" + e.Message + ")"
	}
	return pkiErr(err)
}

// pkiDrift é o caso "a CA honrou o que o CSR pediu": o CheckedIssuer recusa com PROFILE_MISMATCH, cita o
// código e revoga o certificado.
func pkiDrift(code string, tamper func(*pkitest.CertBuilder) *pkitest.CertBuilder) func(*testing.T) (string, bool) {
	return func(*testing.T) (string, bool) {
		out, ca, _, err := pkiIssue(tamper, pkiDeviceID, 30*24*time.Hour)
		var e *pki.IssuanceError
		ok := out == nil && errors.As(err, &e) && e.Reason == pki.ProfileMismatch && strings.Contains(e.Message, code) &&
			len(ca.Revoked()) == 1 && len(ca.Issued()) == 1 && ca.Revoked()[0].Reason == pki.CessationOfOperation
		return fmt.Sprintf("%s; revogados=%d", pkiIssueReason(err), len(ca.Revoked())), ok
	}
}

type pkiOpaqueSigner struct{ k crypto.Signer }

func (o pkiOpaqueSigner) Public() crypto.PublicKey { return o.k.Public() }
func (o pkiOpaqueSigner) Sign(r io.Reader, d []byte, op crypto.SignerOpts) ([]byte, error) {
	return o.k.Sign(r, d, op)
}

// pkiJunkSigner é um KMS que devolve qualquer coisa como assinatura.
type pkiJunkSigner struct {
	pub crypto.PublicKey
	out []byte
	err error
}

func (j pkiJunkSigner) Public() crypto.PublicKey { return j.pub }
func (j pkiJunkSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return j.out, j.err
}

func pkiEntries(now time.Time) []pki.RevokedEntry {
	return []pki.RevokedEntry{{Serial: big.NewInt(0x1234), RevokedAt: now.Add(-time.Hour), Reason: pki.KeyCompromise}}
}

// ---- auxiliares da matrícula ----

type enrClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *enrClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *enrClock) advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

// enrAttestation é a atestação de teste da matrícula: formato "test", dado = enroll.BindingHash(desafio, CSR).
type enrAttestation struct{}

func (enrAttestation) Verify(e enroll.AttestationEvidence, challenge []byte, csr *enroll.Pkcs10Request) (enroll.AttestationLevel, error) {
	if e.Format != "test" || !bytes.Equal(e.Data, enroll.BindingHash(challenge, csr)) {
		return "", errors.New("não cobre desafio e CSR")
	}
	return enroll.Attested, nil
}

// enrInstalled é o verificador da chave mTLS instalada: Evidence[0] precisa ser o clientDataHash recalculado
// pelo servidor; attestedSPKI imita a Key Attestation, que atesta a própria chave.
type enrInstalled struct {
	mu           sync.Mutex
	attestedSPKI []byte
}

func (f *enrInstalled) VerifyInstalledKey(e enroll.InstalledKeyEvidence, hash []byte, _ time.Time) (enroll.InstalledKeyResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e.Format != "apple-appattest" || len(e.Evidence) != 1 || !bytes.Equal(e.Evidence[0], hash) {
		return enroll.InstalledKeyResult{}, errors.New("nonce")
	}
	return enroll.InstalledKeyResult{Level: enroll.Attested, AttestedSPKI: f.attestedSPKI}, nil
}

func (f *enrInstalled) set(spki []byte) { f.mu.Lock(); f.attestedSPKI = spki; f.mu.Unlock() }

// enrRig é a matrícula real ligada à PKI real: EnrollmentService → PkiCertificateIssuer → CheckedIssuer →
// CA de teste, com cadastro, auditoria e desafios em memória.
type enrRig struct {
	clock *enrClock
	h     pkitest.Hierarchy
	ca    *pkitest.InMemoryIssuer
	reg   *enroll.InMemoryDeviceRegistry
	audit *enroll.InMemoryAuditLog
	inst  *enrInstalled
	s     *enroll.EnrollmentService
}

func enrNewRig(t *testing.T) *enrRig {
	t.Helper()
	now := pkiNow()
	c := &enrClock{now: now}
	h := pkitest.NewHierarchy(now, 400*24*time.Hour)
	r := &enrRig{clock: c, h: h, ca: pkitest.NewInMemoryIssuer(h.Current, c.Now, nil), reg: enroll.NewInMemoryDeviceRegistry(),
		audit: &enroll.InMemoryAuditLog{}, inst: &enrInstalled{}}
	issuer := enroll.NewPkiCertificateIssuer(pki.NewCheckedIssuer(r.ca, pki.DefaultDeviceProfile(), c.Now),
		func() *x509.Certificate { return h.Current.Certificate })
	s, err := enroll.NewEnrollmentService(enroll.Deps{Config: enroll.DefaultEnrollmentConfig(), Clock: c.Now,
		Challenges: enroll.NewInMemoryChallengeStore(), Attestation: enrAttestation{}, InstalledKey: r.inst, Issuer: issuer,
		Registry: r.reg, Audit: r.audit})
	if err != nil {
		t.Fatal(err)
	}
	r.s = s
	return r
}

func enrCaller(sub, jkt string) enroll.Caller {
	return enroll.Caller{Subject: sub, JKT: jkt, RequestID: "req-" + jkt}
}

func enrEvidence(challenge string, csr []byte) *enroll.AttestationEvidence {
	p, err := enroll.ParsePkcs10(csr)
	if err != nil {
		// CSR que o leitor recusa: a evidência é qualquer uma, a recusa vem antes
		return &enroll.AttestationEvidence{Format: "test"}
	}
	raw, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil {
		panic(err)
	}
	return &enroll.AttestationEvidence{Format: "test", Data: enroll.BindingHash(raw, p)}
}

func enrReason(err error) string {
	var e *enroll.EnrollmentError
	if errors.As(err, &e) {
		return string(e.Reason)
	}
	return pkiErr(err)
}

// enrTry pede um desafio e matricula com este CSR, com a atestação correta para ele.
func (r *enrRig) enrTry(c enroll.Caller, csr []byte) (*enroll.EnrollmentResult, error) {
	ch, err := r.s.NewChallenge(c)
	if err != nil {
		return nil, err
	}
	return r.s.Enroll(c, ch.Value, csr, enrEvidence(ch.Value, csr))
}

func (r *enrRig) enrMust(t *testing.T, c enroll.Caller, k *ecdsa.PrivateKey) *enroll.EnrollmentResult {
	t.Helper()
	res, err := r.enrTry(c, pkiCSR(k))
	if err != nil {
		t.Fatalf("matrícula de controle: %v", err)
	}
	return res
}

func (r *enrRig) enrPending(t *testing.T, c enroll.Caller, k *ecdsa.PrivateKey) *enroll.EnrollmentResult {
	t.Helper()
	ch, err := r.s.NewChallenge(c)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.s.EnrollPendingAttestation(c, ch.Value, pkiCSR(k), "apple-appattest")
	if err != nil {
		t.Fatalf("matrícula pendente de controle: %v", err)
	}
	return res
}

func (r *enrRig) enrDevice(id string) enroll.RegisteredDevice {
	d, err := r.reg.ByID(id)
	if err != nil || d == nil {
		panic("aparelho sumiu do cadastro")
	}
	return *d
}

// enrComplete manda a atestação da chave instalada com um desafio novo; hash recebe o desafio.
func (r *enrRig) enrComplete(t *testing.T, c enroll.Caller, x5t string, hash func(ch string) []byte) error {
	t.Helper()
	ch, err := r.s.NewChallenge(c)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.s.CompleteAttestation(c, x5t, ch.Value,
		enroll.InstalledKeyEvidence{Format: "apple-appattest", Evidence: [][]byte{hash(ch.Value)}, KeyID: "k"})
	return err
}

func enrClientHash(ch, jkt, spkiS256 string) []byte {
	h, err := enroll.ClientDataHash(ch, jkt, spkiS256)
	if err != nil {
		panic(err)
	}
	return h
}

func enrSPKIS256(k *ecdsa.PrivateKey) string {
	h := sha256.Sum256(pkiSPKI(&k.PublicKey))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// enrGate é o que o gate decide para este aparelho: leitor do cadastro + server.CheckDevice.
func (r *enrRig) enrGate(c enroll.Caller, x5t string) string {
	rec, err := r.reg.Reader(r.audit).FindByX5t(x5t)
	if err != nil {
		return "cadastro: " + err.Error()
	}
	if _, err := server.CheckDevice(rec, &c.Subject, &c.JKT, &x5t); err != nil {
		return err.Error()
	}
	return "aceito"
}

func (r *enrRig) enrRevokedReason(serialHex string) (pki.RevocationReason, bool) {
	n, ok := new(big.Int).SetString(serialHex, 16)
	if !ok {
		return 0, false
	}
	for _, e := range r.ca.Revoked() {
		if e.Serial.Cmp(n) == 0 {
			return e.Reason, true
		}
	}
	return 0, false
}

func (r *enrRig) enrAudited(action string) bool {
	for _, e := range r.audit.Entries() {
		if e.Action == action {
			return true
		}
	}
	return false
}

// ---- casos ----

func init() {
	register(
		// ---- CSR ----
		Case{ID: "BAT-PKI-01", Module: "pki", Attack: "CSR P-256 com a assinatura corrompida (um bit trocado)", Threat: "BK-A10, BK-M4",
			Expected: "os dois leitores recusam (ErrBadCSR, BAD_CSR)",
			Run: func(*testing.T) (string, bool) {
				s := pkiSpec(pkiP256())
				s.sig = func(b []byte) []byte { b[len(b)-1] ^= 1; return b }
				return pkiBothRefuse(s.build())
			}},
		Case{ID: "BAT-PKI-02", Module: "pki", Attack: "CSR com o SPKI da vítima, assinado pela chave do atacante (sem posse da chave)", Threat: "BK-A10, BK-A17",
			Expected: "os dois leitores recusam",
			Run: func(*testing.T) (string, bool) {
				s := pkiSpec(pkiP256())
				s.signWith = pkiP256()
				return pkiBothRefuse(s.build())
			}},
		Case{ID: "BAT-PKI-03", Module: "pki", Attack: "CSR assinado com ecdsa-with-SHA1 (algoritmo fora da lista)", Threat: "BK-A27, BK-M4",
			Expected: "os dois leitores recusam",
			Run: func(*testing.T) (string, bool) {
				s := pkiSpec(pkiP256())
				s.alg = der.Seq(der.OID(pkiOIDSHA1E))
				return pkiBothRefuse(s.build())
			}},
		Case{ID: "BAT-PKI-04", Module: "pki", Attack: "a CA honra o pedido do CSR e emite com basicConstraints CA:true", Threat: "BK-A17",
			Expected: "PROFILE_MISMATCH (BASIC_CONSTRAINTS) e o certificado é revogado",
			Run:      pkiDrift("BASIC_CONSTRAINTS", func(b *pkitest.CertBuilder) *pkitest.CertBuilder { return b.CA(0) })},
		Case{ID: "BAT-PKI-05", Module: "pki", Attack: "a CA honra o pedido do CSR e acrescenta EKU serverAuth", Threat: "BK-A17, ST-36",
			Expected: "PROFILE_MISMATCH (EXTENDED_KEY_USAGE) e o certificado é revogado",
			Run: pkiDrift("EXTENDED_KEY_USAGE", func(b *pkitest.CertBuilder) *pkitest.CertBuilder {
				return b.EKU(pkitest.EKUClientAuth, pkitest.EKUServerAuth)
			})},
		Case{ID: "BAT-PKI-06", Module: "pki", Attack: "a CA honra o pedido do CSR e põe a SAN URI de outro aparelho", Threat: "BK-A12, BK-A17",
			Expected: "PROFILE_MISMATCH (SAN) e o certificado é revogado",
			Run: pkiDrift("SAN", func(b *pkitest.CertBuilder) *pkitest.CertBuilder {
				return b.ClearSans().URI(pki.DefaultNamespace + pkiOtherID)
			})},
		Case{ID: "BAT-PKI-07", Module: "pki", Attack: "a CA emite o certificado para outra chave que não a do CSR", Threat: "BK-A17",
			Expected: "PROFILE_MISMATCH (PUBLIC_KEY) e o certificado é revogado",
			Run:      pkiDrift("PUBLIC_KEY", func(b *pkitest.CertBuilder) *pkitest.CertBuilder { return b.Key(&pkiP256().PublicKey) })},
		Case{ID: "BAT-PKI-08", Module: "pki", Attack: "pedir certificado com device_id só de dígitos (documento ou telefone)", Threat: "BK-A16",
			Expected: "INVALID_REQUEST antes de chegar à CA",
			Run: func(*testing.T) (string, bool) {
				out, ca, _, err := pkiIssue(nil, "12345678901234567", 30*24*time.Hour)
				var e *pki.IssuanceError
				ok := out == nil && errors.As(err, &e) && e.Reason == pki.InvalidRequest && len(ca.Issued()) == 0
				return fmt.Sprintf("%s; emitidos=%d", pkiIssueReason(err), len(ca.Issued())), ok
			}},
		Case{ID: "BAT-PKI-09", Module: "pki", Attack: "pedir certificado de aparelho com 90 dias de validade", Threat: "BK-A13",
			Expected: "INVALID_REQUEST antes de chegar à CA",
			Run: func(*testing.T) (string, bool) {
				out, ca, _, err := pkiIssue(nil, pkiDeviceID, 90*24*time.Hour)
				var e *pki.IssuanceError
				ok := out == nil && errors.As(err, &e) && e.Reason == pki.InvalidRequest && len(ca.Issued()) == 0
				return fmt.Sprintf("%s; emitidos=%d", pkiIssueReason(err), len(ca.Issued())), ok
			}},

		// ---- DER estrito ----
		Case{ID: "BAT-PKI-10", Module: "pki", Attack: "CSR com a SEQUENCE externa em comprimento indefinido (BER 30 80 ... 00 00)", Threat: "ST-191",
			Expected: "der.Read e os dois leitores recusam",
			Run: func(*testing.T) (string, bool) {
				e, _ := der.Read(pkiCSR(pkiP256()))
				b := append(append([]byte{0x30, 0x80}, e.Content...), 0, 0)
				_, derr := der.Read(b)
				got, ok := pkiBothRefuse(b)
				return "der.Read=" + pkiErr(derr) + " " + got, ok && errors.Is(derr, der.ErrMalformed)
			}},
		Case{ID: "BAT-PKI-11", Module: "pki", Attack: "CSR válido com um byte sobrando no fim", Threat: "ST-191",
			Expected: "der.Read e os dois leitores recusam",
			Run: func(*testing.T) (string, bool) {
				b := append(pkiCSR(pkiP256()), 0x00)
				_, derr := der.Read(b)
				got, ok := pkiBothRefuse(b)
				return "der.Read=" + pkiErr(derr) + " " + got, ok && errors.Is(derr, der.ErrMalformed)
			}},
		Case{ID: "BAT-PKI-12", Module: "pki", Attack: "CSR com o comprimento externo não mínimo (84 00 00 HI LO)", Threat: "ST-191",
			Expected: "der.Read e os dois leitores recusam",
			Run: func(*testing.T) (string, bool) {
				e, _ := der.Read(pkiCSR(pkiP256()))
				n := len(e.Content)
				if n < 0 || n > math.MaxUint16 {
					return "CSR maior que 64 KiB", false
				}
				b := append(binary.BigEndian.AppendUint16([]byte{0x30, 0x84, 0, 0}, uint16(n)), e.Content...)
				_, derr := der.Read(b)
				got, ok := pkiBothRefuse(b)
				return "der.Read=" + pkiErr(derr) + " " + got, ok && errors.Is(derr, der.ErrMalformed)
			}},
		Case{ID: "BAT-PKI-13", Module: "pki", Attack: "CSR com version INTEGER negativo (02 01 FF), assinado corretamente", Threat: "ST-191",
			Expected: "os dois leitores recusam",
			Run: func(*testing.T) (string, bool) {
				s := pkiSpec(pkiP256())
				s.version = []byte{der.Integer, 1, 0xff}
				return pkiBothRefuse(s.build())
			}},
		Case{ID: "BAT-PKI-14", Module: "pki", Attack: "CSR com version INTEGER não mínimo (02 02 00 00), assinado corretamente", Threat: "ST-191",
			Expected: "os dois leitores recusam",
			Run: func(*testing.T) (string, bool) {
				s := pkiSpec(pkiP256())
				s.version = []byte{der.Integer, 2, 0, 0}
				return pkiBothRefuse(s.build())
			}},
		Case{ID: "BAT-PKI-15", Module: "pki", Attack: "CSR cuja assinatura ECDSA tem o INTEGER r não mínimo (00 extra)", Threat: "ST-191",
			Expected: "os dois leitores recusam",
			Run: func(*testing.T) (string, bool) {
				s := pkiSpec(pkiP256())
				s.sig = func(b []byte) []byte {
					var rs struct{ R, S *big.Int }
					if _, err := asn1.Unmarshal(b, &rs); err != nil {
						panic(err)
					}
					r := der.Int(rs.R)[2:]
					return der.Seq(der.TLV(der.Integer, append([]byte{0}, r...)), der.Int(rs.S))
				}
				return pkiBothRefuse(s.build())
			}},

		// ---- CRL ----
		Case{ID: "BAT-PKI-16", Module: "pki", Attack: "conferir se a CRL do possessio-crl leva IDP ou extensão crítica", Threat: "BK-A23, BK-A27",
			Expected: "só AKI e cRLNumber, não críticos; InspectCRL sem erro",
			Run: func(*testing.T) (string, bool) {
				now := pkiNow()
				h := pkitest.NewHierarchy(now, 400*24*time.Hour)
				b, err := pki.BuildCRL(h.Current.Signer(), big.NewInt(1), now, now.Add(time.Hour), pkiEntries(now))
				if err != nil {
					return pkiErr(err), false
				}
				rl, err := x509.ParseRevocationList(b)
				if err != nil {
					return pkiErr(err), false
				}
				var ids []string
				crit := false
				for _, e := range rl.Extensions {
					ids = append(ids, e.Id.String())
					crit = crit || e.Critical
				}
				fs := pki.InspectCRL(b, []*x509.Certificate{h.Current.Certificate, h.Next.Certificate}, now)
				ok := len(ids) == 2 && strings.Join(ids, ",") == pkiOIDAKI+","+pkiOIDCRLNum && !crit && pki.Passes(fs)
				return fmt.Sprintf("extensões=%v críticas=%v inspect=%d achados", ids, crit, len(fs)), ok
			}},
		Case{ID: "BAT-PKI-17", Module: "pki", Attack: "publicar a CRL do step-ca, com IDP crítico, para os edges", Threat: "BK-A23",
			Expected: "InspectCRL aponta IDP_PRESENT e CRITICAL_EXTENSION",
			Run: func(*testing.T) (string, bool) {
				now := pkiNow()
				h := pkitest.NewHierarchy(now, 400*24*time.Hour)
				b, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now,
					NextUpdate: now.Add(time.Hour), ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true,
						Value: der.Seq(der.Context(0, true, der.Context(0, true, der.Context(6, false, []byte("http://crl.example.com/d1.crl")))))}}},
					h.Current.Certificate, h.Current.Key)
				if err != nil {
					return pkiErr(err), false
				}
				fs := pki.InspectCRL(b, []*x509.Certificate{h.Current.Certificate}, now)
				var cs []string
				for _, f := range fs {
					cs = append(cs, f.Code)
				}
				got := strings.Join(cs, ",")
				return "achados=" + got, !pki.Passes(fs) && strings.Contains(got, "IDP_PRESENT") && strings.Contains(got, "CRITICAL_EXTENSION")
			}},
		Case{ID: "BAT-PKI-18", Module: "pki", Attack: "assinar CRL com cRLNumber 0 e -1", Threat: "BK-A27",
			Expected: "ErrInvalidCRL nos dois",
			Run: func(*testing.T) (string, bool) {
				now := pkiNow()
				h := pkitest.NewHierarchy(now, 400*24*time.Hour)
				_, e0 := pki.BuildCRL(h.Current.Signer(), big.NewInt(0), now, now.Add(time.Hour), nil)
				_, e1 := pki.BuildCRL(h.Current.Signer(), big.NewInt(-1), now, now.Add(time.Hour), nil)
				return "0=" + pkiErr(e0) + " -1=" + pkiErr(e1), errors.Is(e0, pki.ErrInvalidCRL) && errors.Is(e1, pki.ErrInvalidCRL)
			}},
		Case{ID: "BAT-PKI-19", Module: "pki", Attack: "depois da CRL nº 7, publicar para a mesma intermediária a nº 5 e de novo a nº 7 (rollback da lista), pelo publicador real e, assinada por fora, contra o monitor", Threat: "BK-A27, BK-A28, ST-193",
			Expected: "o CRLPublisher recusa 5 e 7 com ErrCRLNumberRegression; InspectCRLAgainst o anterior aponta CRL_NUMBER_REGRESSION e CRL_NUMBER_REPEATED",
			Run: func(t *testing.T) (string, bool) {
				now := pkiNow()
				h := pkitest.NewHierarchy(now, 400*24*time.Hour)
				sg := h.Current.Signer()
				pub := pki.NewCRLPublisher(pki.NewFileCRLNumberStore(filepath.Join(t.TempDir(), "crl-numbers.json")))
				seven, err := pub.PublishNumber(sg, big.NewInt(7), now, now.Add(time.Hour), pkiEntries(now))
				if err != nil {
					return "controle: " + pkiErr(err), false
				}
				b5, e5 := pub.PublishNumber(sg, big.NewInt(5), now.Add(time.Minute), now.Add(time.Hour), nil)
				b7, e7 := pub.PublishNumber(sg, big.NewInt(7), now.Add(2*time.Minute), now.Add(time.Hour), nil)
				refused := b5 == nil && b7 == nil && errors.Is(e5, pki.ErrCRLNumberRegression) && errors.Is(e7, pki.ErrCRLNumberRegression)
				// o atacante com acesso à chave assina por fora (BuildCRL não guarda estado): o monitor acusa
				_, prev, err := pki.CRLSeen(seven)
				if err != nil {
					return "controle: " + pkiErr(err), false
				}
				trusted := []*x509.Certificate{h.Current.Certificate}
				old5, _ := pki.BuildCRL(sg, big.NewInt(5), now.Add(time.Minute), now.Add(12*time.Hour), nil)
				old7, _ := pki.BuildCRL(sg, big.NewInt(7), now.Add(2*time.Minute), now.Add(12*time.Hour), nil)
				var c5, c7 []string
				for _, f := range pki.InspectCRLAgainst(old5, trusted, now.Add(3*time.Minute), &prev) {
					c5 = append(c5, f.Code)
				}
				for _, f := range pki.InspectCRLAgainst(old7, trusted, now.Add(3*time.Minute), &prev) {
					c7 = append(c7, f.Code)
				}
				detected := strings.Join(c5, ",") == "CRL_NUMBER_REGRESSION" && strings.Join(c7, ",") == "CRL_NUMBER_REPEATED"
				return fmt.Sprintf("publicador nº5=%s; nº7=%s; monitor nº5=%v nº7=%v", pkiErr(e5), pkiErr(e7), c5, c7), refused && detected
			}},
		Case{ID: "BAT-PKI-20", Module: "pki", Attack: "crypto.Signer opaco (KMS) com a chave de outra intermediária atrás do certificado da atual", Threat: "ST-192, BK-A23",
			Expected: "ErrCRLSignature, nenhuma CRL sai",
			Run: func(*testing.T) (string, bool) {
				now := pkiNow()
				h := pkitest.NewHierarchy(now, 400*24*time.Hour)
				sg := pki.CryptoCaSigner{Cert: h.Current.Certificate, Key: pkiOpaqueSigner{h.Next.Key}, Alg: pki.ECDSASHA256}
				b, err := pki.BuildCRL(sg, big.NewInt(1), now, now.Add(time.Hour), pkiEntries(now))
				return fmt.Sprintf("%s; bytes=%d", pkiErr(err), len(b)), b == nil && errors.Is(err, pki.ErrCRLSignature)
			}},
		Case{ID: "BAT-PKI-21", Module: "pki", Attack: "KMS devolve assinatura vazia, lixo ou erro", Threat: "ST-192",
			Expected: "ErrCRLSignature nos três",
			Run: func(*testing.T) (string, bool) {
				now := pkiNow()
				h := pkitest.NewHierarchy(now, 400*24*time.Hour)
				var got []string
				ok := true
				for _, j := range []pkiJunkSigner{{pub: h.Current.Key.Public()}, {pub: h.Current.Key.Public(), out: []byte{0x30, 0x02, 0x05, 0x00}},
					{pub: h.Current.Key.Public(), err: errors.New("kms fora")}} {
					sg := pki.CryptoCaSigner{Cert: h.Current.Certificate, Key: j, Alg: pki.ECDSASHA256}
					b, err := pki.BuildCRL(sg, big.NewInt(1), now, now.Add(time.Hour), nil)
					ok = ok && b == nil && errors.Is(err, pki.ErrCRLSignature)
					got = append(got, pkiErr(err))
				}
				return strings.Join(got, " | "), ok
			}},
		Case{ID: "BAT-PKI-22", Module: "pki", Attack: "assinar CRL com intermediária sem keyUsage cRLSign", Threat: "BK-A27",
			Expected: "ErrInvalidCRL",
			Run: func(*testing.T) (string, bool) {
				now := pkiNow()
				h := pkitest.NewHierarchy(now, 400*24*time.Hour)
				k := pkiP256()
				c := pkitest.Cert().CN("Example Device CA 9").Key(&k.PublicKey).Issuer(h.Root).Validity(now.Add(-time.Hour), now.Add(48*time.Hour)).
					CA(0).KeyUsage(true, pkitest.DigitalSignature, pkitest.KeyCertSign).Build()
				_, err := pki.BuildCRL(pkitest.Ca{Certificate: c, Key: k}.Signer(), big.NewInt(1), now, now.Add(time.Hour), nil)
				return pkiErr(err), errors.Is(err, pki.ErrInvalidCRL)
			}},
		Case{ID: "BAT-PKI-23", Module: "pki", Attack: "CRL vazia forjada por uma intermediária com o mesmo nome da confiada e outra chave", Threat: "BK-A24, BK-A28",
			Expected: "InspectCRL aponta BAD_SIGNATURE",
			Run: func(*testing.T) (string, bool) {
				now := pkiNow()
				h := pkitest.NewHierarchy(now, 400*24*time.Hour)
				fake := pkitest.Intermediate(h.Root, "Example Device CA 1", now, 400*24*time.Hour)
				b, err := pki.BuildCRL(fake.Signer(), big.NewInt(99), now, now.Add(time.Hour), nil)
				if err != nil {
					return "controle: " + pkiErr(err), false
				}
				fs := pki.InspectCRL(b, []*x509.Certificate{h.Current.Certificate}, now)
				var cs []string
				for _, f := range fs {
					cs = append(cs, f.Code)
				}
				return "achados=" + strings.Join(cs, ","), !pki.Passes(fs) && strings.Contains(strings.Join(cs, ","), "BAD_SIGNATURE")
			}},
	)

	register(
		// ---- desafio ----
		Case{ID: "BAT-ENR-01", Module: "enroll", Attack: "reusar o desafio de uma matrícula que deu certo (replay)", Threat: "BK-A11",
			Expected: "CHALLENGE_UNKNOWN",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				ch, _ := r.s.NewChallenge(c)
				csr := pkiCSR(pkiP256())
				if _, err := r.s.Enroll(c, ch.Value, csr, enrEvidence(ch.Value, csr)); err != nil {
					return "controle: " + enrReason(err), false
				}
				csr2 := pkiCSR(pkiP256()) // mesma sessão, mesma chave DPoP, outra chave mTLS
				_, err := r.s.Enroll(c, ch.Value, csr2, enrEvidence(ch.Value, csr2))
				return enrReason(err), enrReason(err) == string(enroll.ChallengeUnknown) && len(r.reg.All()) == 1
			}},
		Case{ID: "BAT-ENR-02", Module: "enroll", Attack: "errar o CSR de propósito e tentar de novo com o mesmo desafio", Threat: "BK-A11",
			Expected: "BAD_CSR e depois CHALLENGE_UNKNOWN (a primeira tentativa gasta o desafio)",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				ch, _ := r.s.NewChallenge(c)
				_, e1 := r.s.Enroll(c, ch.Value, []byte{0x30, 0x00}, &enroll.AttestationEvidence{Format: "test"})
				csr := pkiCSR(pkiP256())
				_, e2 := r.s.Enroll(c, ch.Value, csr, enrEvidence(ch.Value, csr))
				return enrReason(e1) + " → " + enrReason(e2), enrReason(e1) == string(enroll.BadCSR) && enrReason(e2) == string(enroll.ChallengeUnknown)
			}},
		Case{ID: "BAT-ENR-03", Module: "enroll", Attack: "usar o desafio 5 min depois de emitido", Threat: "BK-A11",
			Expected: "CHALLENGE_EXPIRED",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				ch, _ := r.s.NewChallenge(c)
				r.clock.advance(5 * time.Minute)
				csr := pkiCSR(pkiP256())
				_, err := r.s.Enroll(c, ch.Value, csr, enrEvidence(ch.Value, csr))
				return enrReason(err), enrReason(err) == string(enroll.ChallengeExpired) && len(r.reg.All()) == 0
			}},
		Case{ID: "BAT-ENR-04", Module: "enroll", Attack: "usar o desafio emitido para outro usuário (outro sub, outra chave DPoP)", Threat: "BK-A11",
			Expected: "CHALLENGE_KEY_MISMATCH, nada gravado",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				ch, _ := r.s.NewChallenge(enrCaller("vitima", "JKTv1"))
				c := enrCaller("atacante", "JKTx1")
				csr := pkiCSR(pkiP256())
				_, err := r.s.Enroll(c, ch.Value, csr, enrEvidence(ch.Value, csr))
				return enrReason(err), enrReason(err) == string(enroll.ChallengeKeyMismatch) && len(r.reg.All()) == 0
			}},
		Case{ID: "BAT-ENR-05", Module: "enroll", Attack: "mesmo usuário, mas o proof DPoP é de outra chave que não a do desafio (jkt não bate)", Threat: "BK-A11",
			Expected: "CHALLENGE_KEY_MISMATCH",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				ch, _ := r.s.NewChallenge(enrCaller("u1", "JKTa1"))
				c := enrCaller("u1", "JKTb2")
				csr := pkiCSR(pkiP256())
				_, err := r.s.Enroll(c, ch.Value, csr, enrEvidence(ch.Value, csr))
				return enrReason(err), enrReason(err) == string(enroll.ChallengeKeyMismatch) && len(r.reg.All()) == 0
			}},
		Case{ID: "BAT-ENR-06", Module: "enroll", Attack: "atestação válida para o CSR da chave A, enviada junto com o CSR da chave B", Threat: "BK-A18",
			Expected: "ATTESTATION_INVALID, nada emitido",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				ch, _ := r.s.NewChallenge(c)
				csrA, csrB := pkiCSR(pkiP256()), pkiCSR(pkiP256())
				_, err := r.s.Enroll(c, ch.Value, csrB, enrEvidence(ch.Value, csrA))
				return fmt.Sprintf("%s; emitidos=%d", enrReason(err), len(r.ca.Issued())),
					enrReason(err) == string(enroll.AttestationInvalid) && len(r.ca.Issued()) == 0 && len(r.reg.All()) == 0
			}},

		// ---- CSR na matrícula ----
		Case{ID: "BAT-ENR-07", Module: "enroll", Attack: "matricular com chave fraca: RSA 1024 e EC P-224", Threat: "BK-M4, BK-A10",
			Expected: "BAD_CSR nos dois",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				rk, err := rsa.GenerateKey(rand.Reader, 1024)
				if err != nil {
					return "controle: " + err.Error(), false
				}
				ek, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
				if err != nil {
					return "controle: " + err.Error(), false
				}
				var got []string
				ok := true
				for i, k := range []crypto.Signer{rk, ek} {
					csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
					if err != nil {
						return "controle: " + err.Error(), false
					}
					_, err = r.enrTry(enrCaller("u1", fmt.Sprintf("JKTw%d", i)), csr)
					got = append(got, enrReason(err))
					ok = ok && enrReason(err) == string(enroll.BadCSR)
				}
				return "rsa1024=" + got[0] + " p224=" + got[1], ok && len(r.ca.Issued()) == 0
			}},
		Case{ID: "BAT-ENR-08", Module: "enroll", Attack: "matricular com algoritmo fora do BK-M4: Ed25519, P-384 com ecdsa-with-SHA256, P-256 com ecdsa-with-SHA384 (S-0064: P-384 só com SHA-384)", Threat: "BK-M4, BK-CA07",
			Expected: "BAD_CSR nos três",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				_, edk, _ := ed25519.GenerateKey(rand.Reader)
				p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				p256 := pkiP256()
				var csrs [][]byte
				for _, tc := range []struct {
					k   crypto.Signer
					alg x509.SignatureAlgorithm
				}{{edk, x509.PureEd25519}, {p384, x509.ECDSAWithSHA256}, {p256, x509.ECDSAWithSHA384}} {
					b, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{SignatureAlgorithm: tc.alg}, tc.k)
					if err != nil {
						return "controle: " + err.Error(), false
					}
					csrs = append(csrs, b)
				}
				var got []string
				ok := true
				for i, b := range csrs {
					_, err := r.enrTry(enrCaller("u1", fmt.Sprintf("JKTe%d", i)), b)
					got = append(got, enrReason(err))
					ok = ok && enrReason(err) == string(enroll.BadCSR)
				}
				return strings.Join(got, ","), ok && len(r.ca.Issued()) == 0
			}},
		Case{ID: "BAT-ENR-09", Module: "enroll", Attack: "CSR com extensionRequest pedindo CA:true, EKU serverAuth e a SAN URI de outro aparelho", Threat: "BK-A12, BK-A17, BK-A34",
			Expected: "BAD_CSR (atributos precisam vir vazios), nada emitido",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				exts := der.Seq(
					der.Seq(der.OID("2.5.29.19"), der.Bool(true), der.Octets(der.Seq(der.Bool(true)))),
					der.Seq(der.OID("2.5.29.37"), der.Octets(der.Seq(der.OID(pkitest.EKUServerAuth)))),
					der.Seq(der.OID("2.5.29.17"), der.Octets(der.Seq(der.Context(6, false, []byte(pki.DefaultNamespace+pkiOtherID))))))
				s := pkiSpec(pkiP256())
				s.attrs = der.Context(0, true, der.Seq(der.OID(pkiOIDExtReq), der.SetOf(exts)))
				csr := s.build()
				_, perr := pki.ParseCSR(csr) // o leitor da PKI ignora atributos; quem barra é a matrícula e o perfil
				_, err := r.enrTry(enrCaller("u1", "JKTa1"), csr)
				return fmt.Sprintf("enroll=%s (pki.ParseCSR=%s); emitidos=%d", enrReason(err), pkiErr(perr), len(r.ca.Issued())),
					enrReason(err) == string(enroll.BadCSR) && len(r.ca.Issued()) == 0
			}},
		Case{ID: "BAT-ENR-10", Module: "enroll", Attack: "CSR de matrícula com CN escolhido pelo cliente (tentar fixar o device_id)", Threat: "BK-A34",
			Expected: "BAD_CSR",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				s := pkiSpec(pkiP256())
				s.subject = pkiCN(pkiOtherID)
				_, err := r.enrTry(enrCaller("u1", "JKTa1"), s.build())
				return enrReason(err), enrReason(err) == string(enroll.BadCSR) && len(r.ca.Issued()) == 0
			}},
		Case{ID: "BAT-ENR-11", Module: "enroll", Attack: "renovar com CSR cujo CN é o device_id de outro aparelho", Threat: "BK-A12, BK-A14",
			Expected: "BAD_CSR, o cadastro não muda",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				mine := r.enrMust(t, c, pkiP256())
				victim := r.enrMust(t, enrCaller("u2", "JKTv1"), pkiP256())
				s := pkiSpec(pkiP256())
				s.subject = pkiCN(victim.DeviceID)
				before := len(r.ca.Issued())
				_, err := r.s.Renew(c, mine.Certificate.X5tS256(), s.build())
				d := r.enrDevice(mine.DeviceID)
				return enrReason(err), enrReason(err) == string(enroll.BadCSR) && len(r.ca.Issued()) == before &&
					d.X5tS256 == mine.Certificate.X5tS256()
			}},

		// ---- ST-190: atestação depois da matrícula ----
		Case{ID: "BAT-ENR-12", Module: "enroll", Attack: "iOS que nunca atesta usa o certificado pending_attestation no gate, renova e troca de sessão", Threat: "ST-190",
			Expected: "gate recusa (inativo), sem aparelho vinculado, Renew e Rebind DEVICE_NOT_ACTIVE",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				res := r.enrPending(t, c, pkiP256())
				x5t := res.Certificate.X5tS256()
				gate := r.enrGate(c, x5t)
				bound, berr := r.reg.Reader(r.audit).HasBoundDevice(c.Subject)
				_, eRenew := r.s.Renew(c, x5t, pkiCSR(pkiP256()))
				_, eRebind := r.s.Rebind(enrCaller("u1", "JKTa9"), x5t)
				d := r.enrDevice(res.DeviceID)
				got := fmt.Sprintf("estado=%s gate=%q vinculado=%v renew=%s rebind=%s", d.State, gate, bound, enrReason(eRenew), enrReason(eRebind))
				return got, d.State == enroll.PendingAttestation && gate != "aceito" && berr == nil && !bound &&
					enrReason(eRenew) == string(enroll.DeviceNotActive) && enrReason(eRebind) == string(enroll.DeviceNotActive)
			}},
		Case{ID: "BAT-ENR-13", Module: "enroll", Attack: "deixar o prazo da atestação vencer e tentar atestar depois", Threat: "ST-190",
			Expected: "ATTESTATION_EXPIRED; Sweep revoga aparelho e certificado (privilegeWithdrawn), série na CRL",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				k := pkiP256()
				res := r.enrPending(t, c, k)
				r.clock.advance(enroll.DefaultEnrollmentConfig().AttestationWindow())
				late := r.enrComplete(t, c, res.Certificate.X5tS256(), func(ch string) []byte { return enrClientHash(ch, c.JKT, enrSPKIS256(k)) })
				n := r.s.Sweep()
				d := r.enrDevice(res.DeviceID)
				reason, revoked := r.enrRevokedReason(res.Certificate.Serial)
				now := r.clock.Now().Truncate(time.Second)
				crl, err := pki.BuildCRL(r.h.Current.Signer(), big.NewInt(1), now, now.Add(time.Hour), r.ca.Revoked())
				inCRL := false
				if err == nil {
					if rl, perr := x509.ParseRevocationList(crl); perr == nil {
						want, _ := new(big.Int).SetString(res.Certificate.Serial, 16)
						for _, e := range rl.RevokedCertificateEntries {
							inCRL = inCRL || (e.SerialNumber.Cmp(want) == 0 && e.ReasonCode == int(pki.PrivilegeWithdrawn))
						}
					}
				}
				after := r.enrComplete(t, c, res.Certificate.X5tS256(), func(ch string) []byte { return enrClientHash(ch, c.JKT, enrSPKIS256(k)) })
				got := fmt.Sprintf("atrasada=%s sweep=%d estado=%s CA=%v/%s naCRL=%v depois=%s", enrReason(late), n, d.State, revoked, reason,
					inCRL, enrReason(after))
				return got, enrReason(late) == string(enroll.AttestationExpired) && n >= 1 && d.State == enroll.Revoked && revoked &&
					reason == pki.PrivilegeWithdrawn && inCRL && enrReason(after) == string(enroll.AttestationNotPending) &&
					r.enrAudited("attestation_expired")
			}},
		Case{ID: "BAT-ENR-14", Module: "enroll", Attack: "atestação da plataforma válida, mas de outra chave que não a chave mTLS registrada", Threat: "ST-190, BK-B15",
			Expected: "ATTESTATION_INVALID, aparelho continua pendente, recusa auditada (controle: chave certa ativa)",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				k := pkiP256()
				res := r.enrPending(t, c, k)
				good := func(ch string) []byte { return enrClientHash(ch, c.JKT, enrSPKIS256(k)) }
				r.inst.set(pkiSPKI(&pkiP256().PublicKey))
				err := r.enrComplete(t, c, res.Certificate.X5tS256(), good)
				st := r.enrDevice(res.DeviceID).State
				r.inst.set(pkiSPKI(&k.PublicKey))
				ctl := r.enrComplete(t, c, res.Certificate.X5tS256(), good)
				got := fmt.Sprintf("%s estado=%s; controle=%s estado=%s", enrReason(err), st, enrReason(ctl), r.enrDevice(res.DeviceID).State)
				return got, enrReason(err) == string(enroll.AttestationInvalid) && st == enroll.PendingAttestation && r.enrAudited("attestation_refused") &&
					ctl == nil && r.enrDevice(res.DeviceID).State == enroll.Active
			}},
		Case{ID: "BAT-ENR-15", Module: "enroll", Attack: "evidência App Attest com clientDataHash montado sobre o SPKI de outra chave", Threat: "ST-190, BK-B8, BK-B15",
			Expected: "ATTESTATION_INVALID (o servidor recalcula com o SPKI registrado)",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				res := r.enrPending(t, c, pkiP256())
				other := enrSPKIS256(pkiP256())
				err := r.enrComplete(t, c, res.Certificate.X5tS256(), func(ch string) []byte { return enrClientHash(ch, c.JKT, other) })
				st := r.enrDevice(res.DeviceID).State
				return fmt.Sprintf("%s estado=%s", enrReason(err), st), enrReason(err) == string(enroll.AttestationInvalid) && st == enroll.PendingAttestation
			}},
		Case{ID: "BAT-ENR-16", Module: "enroll", Attack: "pedir matrícula pendente com formato que não pode atestar depois (android-key)", Threat: "ST-190",
			Expected: "ATTESTATION_REQUIRED e o desafio é gasto",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				ch, _ := r.s.NewChallenge(c)
				_, e1 := r.s.EnrollPendingAttestation(c, ch.Value, pkiCSR(pkiP256()), "android-key")
				_, e2 := r.s.EnrollPendingAttestation(c, ch.Value, pkiCSR(pkiP256()), "apple-appattest")
				return enrReason(e1) + " → " + enrReason(e2), enrReason(e1) == string(enroll.AttestationRequired) &&
					enrReason(e2) == string(enroll.ChallengeUnknown) && len(r.ca.Issued()) == 0
			}},
		Case{ID: "BAT-ENR-17", Module: "enroll", Attack: "outro usuário apresenta o certificado pendente da vítima e completa a atestação", Threat: "ST-190, ST-25",
			Expected: "USER_MISMATCH, vítima continua pendente",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				k := pkiP256()
				res := r.enrPending(t, enrCaller("vitima", "JKTv1"), k)
				c := enrCaller("atacante", "JKTx1")
				err := r.enrComplete(t, c, res.Certificate.X5tS256(), func(ch string) []byte { return enrClientHash(ch, c.JKT, enrSPKIS256(k)) })
				st := r.enrDevice(res.DeviceID).State
				return fmt.Sprintf("%s estado=%s", enrReason(err), st), enrReason(err) == string(enroll.UserMismatch) && st == enroll.PendingAttestation
			}},

		// ---- aparelho revogado ----
		Case{ID: "BAT-ENR-18", Module: "enroll", Attack: "aparelho revogado tenta renovar, trocar de sessão, passar no gate e rematricular a mesma chave", Threat: "BK-A31, BK-A34, S5",
			Expected: "DEVICE_NOT_ACTIVE, DEVICE_NOT_ACTIVE, gate recusa, KEY_REUSED; nenhum certificado novo",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				c := enrCaller("u1", "JKTa1")
				k := pkiP256()
				res := r.enrMust(t, c, k)
				x5t := res.Certificate.X5tS256()
				if err := r.s.Revoke("admin", res.DeviceID, "r1"); err != nil {
					return "controle: " + enrReason(err), false
				}
				issued := len(r.ca.Issued())
				_, eRenew := r.s.Renew(c, x5t, pkiCSR(pkiP256()))
				_, eRebind := r.s.Rebind(enrCaller("u1", "JKTa2"), x5t)
				gate := r.enrGate(c, x5t)
				_, eAgain := r.enrTry(enrCaller("u1", "JKTa3"), pkiCSR(k))
				reason, revoked := r.enrRevokedReason(res.Certificate.Serial)
				got := fmt.Sprintf("renew=%s rebind=%s gate=%q rematricula=%s CA=%v/%s novos=%d", enrReason(eRenew), enrReason(eRebind), gate,
					enrReason(eAgain), revoked, reason, len(r.ca.Issued())-issued)
				return got, enrReason(eRenew) == string(enroll.DeviceNotActive) && enrReason(eRebind) == string(enroll.DeviceNotActive) &&
					gate != "aceito" && enrReason(eAgain) == string(enroll.KeyReused) && revoked && reason == pki.CessationOfOperation &&
					len(r.ca.Issued()) == issued
			}},
		Case{ID: "BAT-ENR-19", Module: "enroll", Attack: "conferir se o certificado do aparelho revogado fica fora da CRL publicada", Threat: "BK-A24, S5",
			Expected: "série na CRL com cessationOfOperation; InspectCRL sem erro",
			Run: func(t *testing.T) (string, bool) {
				r := enrNewRig(t)
				res := r.enrMust(t, enrCaller("u1", "JKTa1"), pkiP256())
				if err := r.s.Revoke("admin", res.DeviceID, "r1"); err != nil {
					return "controle: " + enrReason(err), false
				}
				now := r.clock.Now().Truncate(time.Second)
				crl, err := pki.BuildCRL(r.h.Current.Signer(), big.NewInt(1), now, now.Add(time.Hour), r.ca.Revoked())
				if err != nil {
					return pkiErr(err), false
				}
				rl, err := x509.ParseRevocationList(crl)
				if err != nil {
					return pkiErr(err), false
				}
				want, _ := new(big.Int).SetString(res.Certificate.Serial, 16)
				in := false
				for _, e := range rl.RevokedCertificateEntries {
					in = in || (e.SerialNumber.Cmp(want) == 0 && e.ReasonCode == int(pki.CessationOfOperation))
				}
				fs := pki.InspectCRL(crl, []*x509.Certificate{r.h.Current.Certificate, r.h.Next.Certificate}, now)
				return fmt.Sprintf("naCRL=%v entradas=%d inspect=%v", in, len(rl.RevokedCertificateEntries), pki.Passes(fs)), in && pki.Passes(fs)
			}},
	)
}
