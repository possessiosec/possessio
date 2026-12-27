// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	platform "possessiosec.com/possessio/go/attest"
)

// O caminho do Android com o verificador de verdade: o Keystore fixa o attestationChallenge ao criar a chave, antes
// de o SPKI existir, então o SDK (createMtlsKey) usa spki = "-" (BK-B8) e o SPKI vem na folha da cadeia.

type androidDevice struct {
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
}

func newAndroidDevice(t *testing.T) androidDevice {
	t.Helper()
	k := p256()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "raiz de teste"}, NotBefore: t0.Add(-time.Hour),
		NotAfter: t0.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return androidDevice{c, k}
}

// keystore devolve a cadeia que o Keystore entrega para a chave k criada com esse attestationChallenge, no TEE.
func (a androidDevice) keystore(t *testing.T, k *ecdsa.PrivateKey, challenge []byte) [][]byte {
	t.Helper()
	type list struct{}
	ext, err := asn1.Marshal(struct {
		Version       int
		Level         asn1.Enumerated
		KMVersion     int
		KMLevel       asn1.Enumerated
		Challenge, ID []byte
		SW, TEE       list
	}{300, 1, 300, 1, challenge, []byte{}, list{}, list{}})
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Android Keystore Key"}, NotBefore: t0.Add(-time.Hour),
		NotAfter: t0.Add(24 * time.Hour), ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}, Value: ext}}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.root, &k.PublicKey, a.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{der, a.root.Raw}
}

// androidEnroll pede o desafio da atestação, cria a chave mTLS com ele e matricula com atestação pendente.
func androidEnroll(t *testing.T, a androidDevice) (p pending, k *ecdsa.PrivateKey, attestChallenge string) {
	t.Helper()
	h := newHarness()
	h.config = h.config.WithDeferredFormats("android-key")
	s := h.service(t)
	v, err := platform.NewAndroidKeyVerifier(platform.AndroidKeyConfig{Roots: []*x509.Certificate{a.root}})
	if err != nil {
		t.Fatal(err)
	}
	s.d.InstalledKey = PlatformAttestation{AndroidKey: v}
	c := caller("u1", "J1")
	att, err := s.NewChallenge(c)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := s.NewChallenge(c)
	if err != nil {
		t.Fatal(err)
	}
	k = p256()
	r, err := s.EnrollPendingAttestation(c, ch.Value, csrOf(k), "android-key")
	if err != nil {
		t.Fatal(err)
	}
	return pending{h, s, r, spkiS256(k), c}, k, att.Value
}

func (p pending) android(challenge string, chain [][]byte) error {
	_, err := p.s.CompleteAttestation(p.c, p.r.Certificate.X5tS256(), challenge, InstalledKeyEvidence{Format: "android-key", Evidence: chain})
	return err
}

func TestAndroidMtlsKeyAttestedAtCreationActivatesTheDevice(t *testing.T) {
	a := newAndroidDevice(t)
	p, k, ch := androidEnroll(t, a)
	if err := p.android(ch, a.keystore(t, k, clientHash(ch, p.c.JKT, "-"))); err != nil {
		t.Fatal(err)
	}
	if d := p.h.device(t, p.r.DeviceID); d.State != Active || d.AttestationLevel != Attested {
		t.Errorf("%+v", d)
	}
}

func TestAndroidEvidenceForAnotherKeySessionOrChallengeIsRefused(t *testing.T) {
	a, forged := newAndroidDevice(t), newAndroidDevice(t)
	for name, chain := range map[string]func(p pending, k *ecdsa.PrivateKey, ch string) [][]byte{
		"outra chave de hardware, hash com o SPKI do mTLS": func(p pending, _ *ecdsa.PrivateKey, ch string) [][]byte {
			return a.keystore(t, p256(), clientHash(ch, p.c.JKT, p.key))
		},
		"outra chave de hardware, hash da criação": func(p pending, _ *ecdsa.PrivateKey, ch string) [][]byte {
			return a.keystore(t, p256(), clientHash(ch, p.c.JKT, "-"))
		},
		"outra sessão": func(_ pending, k *ecdsa.PrivateKey, ch string) [][]byte {
			return a.keystore(t, k, clientHash(ch, "J9", "-"))
		},
		"outro desafio": func(p pending, k *ecdsa.PrivateKey, _ string) [][]byte {
			return a.keystore(t, k, clientHash("b3V0cm8", p.c.JKT, "-"))
		},
		"raiz que não é a configurada": func(p pending, k *ecdsa.PrivateKey, ch string) [][]byte {
			return forged.keystore(t, k, clientHash(ch, p.c.JKT, "-"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, k, ch := androidEnroll(t, a)
			expect(t, AttestationInvalid, p.android(ch, chain(p, k, ch)))
			if d := p.h.device(t, p.r.DeviceID); d.State != PendingAttestation {
				t.Error("continua pendente")
			}
		})
	}
}

// O App Attest continua preso ao SPKI da chave mTLS: a chave atestada é outra, e "-" deixaria a mTLS de fora.
func TestAppAttestStillNeedsTheMtlsSPKIInTheHash(t *testing.T) {
	p := enrollPending(t)
	expect(t, AttestationInvalid, p.complete(t, p.c, func(ch string) []byte { return clientHash(ch, p.c.JKT, "-") }))
	if bytes.Equal(p.good("x"), clientHash("x", p.c.JKT, "-")) {
		t.Fatal("hashes iguais")
	}
}

// Um verificador que não diga qual chave foi atestada não ativa o aparelho: sem o SPKI da folha, o "-" do hash
// deixaria a chave mTLS sem conferência.
type androidWithoutSPKI struct{}

func (androidWithoutSPKI) VerifyInstalledKey(InstalledKeyEvidence, []byte, time.Time) (InstalledKeyResult, error) {
	return InstalledKeyResult{Level: Attested}, nil
}

func TestAndroidResultWithoutTheAttestedKeyIsRefused(t *testing.T) {
	a := newAndroidDevice(t)
	p, k, ch := androidEnroll(t, a)
	p.s.d.InstalledKey = androidWithoutSPKI{}
	expect(t, AttestationInvalid, p.android(ch, a.keystore(t, k, clientHash(ch, p.c.JKT, "-"))))
}

// A atestação válida do aparelho A não ativa o aparelho B (de outro usuário, como no roubo da cadeia): nem a cadeia capturada de A (desafio e
// sessão de A), nem a chave de A atestada com o desafio e a sessão de B (a folha é a mTLS de A, não a de B).
func TestAndroidAttestationOfOneDeviceDoesNotActivateAnother(t *testing.T) {
	a := newAndroidDevice(t)
	for name, c := range map[string]struct {
		want   Reason
		bChain func(p pending, kA *ecdsa.PrivateKey, chA, chB string, cB Caller) [][]byte
	}{
		"cadeia capturada de A": {ChallengeKeyMismatch, func(p pending, kA *ecdsa.PrivateKey, chA, _ string, _ Caller) [][]byte {
			return a.keystore(t, kA, clientHash(chA, p.c.JKT, "-"))
		}},
		"chave de A com o desafio de B": {AttestationInvalid, func(_ pending, kA *ecdsa.PrivateKey, _, chB string, cB Caller) [][]byte {
			return a.keystore(t, kA, clientHash(chB, cB.JKT, "-"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			p, kA, chA := androidEnroll(t, a)
			cB := caller("u2", "J2")
			attB, err := p.s.NewChallenge(cB)
			if err != nil {
				t.Fatal(err)
			}
			ch, err := p.s.NewChallenge(cB)
			if err != nil {
				t.Fatal(err)
			}
			kB := p256()
			rB, err := p.s.EnrollPendingAttestation(cB, ch.Value, csrOf(kB), "android-key")
			if err != nil {
				t.Fatal(err)
			}
			use := attB.Value
			if c.want == ChallengeKeyMismatch {
				use = chA
			}
			pB := pending{p.h, p.s, rB, spkiS256(kB), cB}
			expect(t, c.want, pB.android(use, c.bChain(p, kA, chA, attB.Value, cB)))
			if d := p.h.device(t, rB.DeviceID); d.State != PendingAttestation {
				t.Errorf("B: %+v", d)
			}
		})
	}
}

// A cadeia capturada não serve de novo: o desafio dentro dela é de uso único e vence em cinco minutos.
func TestAndroidCapturedAttestationIsNotReplayed(t *testing.T) {
	a := newAndroidDevice(t)
	t.Run("desafio já usado", func(t *testing.T) {
		p, k, ch := androidEnroll(t, a)
		chain := a.keystore(t, k, clientHash(ch, p.c.JKT, "-"))
		if _, err := p.s.CompleteAttestation(p.c, "x5t-de-outro", ch, InstalledKeyEvidence{Format: "android-key", Evidence: chain}); err == nil {
			t.Fatal("aceitou outro certificado")
		}
		expect(t, ChallengeUnknown, p.android(ch, chain))
		if d := p.h.device(t, p.r.DeviceID); d.State != PendingAttestation {
			t.Errorf("%+v", d)
		}
	})
	t.Run("desafio vencido", func(t *testing.T) {
		p, k, ch := androidEnroll(t, a)
		chain := a.keystore(t, k, clientHash(ch, p.c.JKT, "-"))
		p.h.clock.advance(5*time.Minute + time.Second)
		expect(t, ChallengeExpired, p.android(ch, chain))
	})
}
