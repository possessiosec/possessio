// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"time"

	"possessiosec.com/possessio/go/enroll"
	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
	"possessiosec.com/possessio/go/server"
)

// enrollRegistry liga o cadastro real do serviço de matrícula ao gate.
type enrollRegistry struct{ enroll.RegistryReader }

func (enrollRegistry) Observe(Observation) {}

// noAttestationVerifier: a matrícula aqui vem sem evidência de atestação, e nada chega a ser conferido.
type noAttestationVerifier struct{}

func (noAttestationVerifier) Verify(enroll.AttestationEvidence, []byte, *enroll.Pkcs10Request) (enroll.AttestationLevel, error) {
	return "", errors.New("sem atestação")
}

// TestRecoveryAfterHostileFirstEnrollment exercita a recuperação de quem teve um aparelho cadastrado por outra
// pessoa antes dele: o invasor tem a senha e cadastra primeiro. O serviço de matrícula, o cadastro e o gate são os
// reais; só a CA é de teste. O procedimento está em docs/server-requirements.md ("Recovery when an intruder
// enrolled first"): provedor de login, revogação do aparelho hostil, matrícula do dono com o passo a mais.
func TestRecoveryAfterHostileFirstEnrollment(t *testing.T) {
	f := r4(t, "monitor", false) // /v1/accounts/** exige dpop+device, /v1/files/** exige dpop, ambas em observação
	const subject = "user-1"
	now := func() time.Time { return f.now }
	h := pkitest.NewHierarchy(f.now, 400*24*time.Hour)
	reg := enroll.NewInMemoryDeviceRegistry()
	audit := &enroll.InMemoryAuditLog{}
	svc, err := enroll.NewEnrollmentService(enroll.Deps{Config: enroll.DefaultEnrollmentConfig().WithAllowUnattested(true), Clock: now,
		Challenges: enroll.NewInMemoryChallengeStore(), Registry: reg, Audit: audit, Attestation: noAttestationVerifier{},
		Issuer: enroll.NewPkiCertificateIssuer(pki.NewCheckedIssuer(pkitest.NewInMemoryIssuer(h.Current, now, nil), pki.DefaultDeviceProfile(), now),
			func() *x509.Certificate { return h.Current.Certificate })})
	if err != nil {
		t.Fatal(err)
	}
	gk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.g = NewWith(f.g.cfg.Load(), now, server.NewMemoryReplayCache(now), enrollRegistry{reg.Reader(audit)},
		server.AssertionKey{Kid: "k", Priv: gk}, Options{})

	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	jkt := func(k *ecdsa.PrivateKey) string {
		j, err := server.Thumbprint(pubJWK(k))
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	reqID := 0
	signUp := func(k *ecdsa.PrivateKey, stepUp bool) (string, enroll.Reason) {
		reqID++
		c := enroll.Caller{Subject: subject, JKT: jkt(k), StepUp: stepUp, RequestID: fmt.Sprintf("enroll-%d", reqID)}
		ch, err := svc.NewChallenge(c)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key())
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc.Enroll(c, ch.Value, csr, nil)
		var e *enroll.EnrollmentError
		if errors.As(err, &e) {
			return "", e.Reason
		}
		if err != nil {
			t.Fatal(err)
		}
		return res.DeviceID, ""
	}
	// pass: k == nil é o cliente antigo, com token ao portador; senão token vinculado à chave e prova DPoP dela
	pass := func(path string, k *ecdsa.PrivateKey) bool {
		hd := map[string][]string{"authorization": {"Bearer " + f.tok(subject, nil)}}
		if k != nil {
			tok := f.tok(subject, k)
			proof := sign(k, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": pubJWK(k)},
				map[string]any{"jti": fmt.Sprintf("jti-%08d", f.jti.Add(1)), "htm": "GET", "htu": chOrigin + path, "iat": f.now.Unix(), "ath": server.Ath(tok)})
			hd = map[string][]string{"authorization": {"DPoP " + tok}, "dpop": {proof}}
		}
		return f.g.Check(&CheckRequest{RequestID: "r", Method: "GET", RawPath: path, Authority: "api.example.com",
			Headers: hd, SourceAddress: "203.0.113.7"}).Forward
	}
	intruder, owner := key(), key()
	// intruderOnToken: a rota só de token prova a chave do token e não consulta o cadastro. Lá, quem para o invasor é
	// o provedor de login, que deixa de emitir token a ele (passo 1 do procedimento, fora do gate).
	state := func(when string, oldClient, intruderOnToken, intruderOnDevice, ownerKey bool) {
		t.Helper()
		for _, r := range []struct {
			path     string
			intruder bool
		}{{"/v1/files/x", intruderOnToken}, {"/v1/accounts/x", intruderOnDevice}} {
			for _, c := range []struct {
				name string
				k    *ecdsa.PrivateKey
				want bool
			}{{"cliente antigo do dono", nil, oldClient}, {"aparelho do invasor", intruder, r.intruder}, {"aparelho do dono", owner, ownerKey}} {
				if c.k == owner && !ownerKey {
					continue // antes da matrícula do dono a chave dele não é de ninguém: fora da pergunta
				}
				if got := pass(r.path, c.k); got != c.want {
					t.Errorf("%s, %s, %s: passou=%v, queria %v", when, r.path, c.name, got, c.want)
				}
			}
		}
	}

	// Antes de tudo, sem aparelho nenhum, o cliente antigo passa em observação.
	state("antes do cadastro", true, true, false, false)

	hostile, why := signUp(intruder, false)
	if why != "" {
		t.Fatalf("primeira matrícula, com a senha: %s", why)
	}
	// O dano: o invasor entra, e o dono, que só tem o cliente antigo, fica de fora mesmo em observação.
	state("depois do cadastro hostil", false, true, true, false)

	// Passo 2: o operador revoga. O invasor sai da rota de aparelho. O dono continua de fora: aparelho revogado ainda conta.
	if err := svc.Revoke("operador", hostile, "revoke-1"); err != nil {
		t.Fatal(err)
	}
	state("depois da revogação", false, true, false, false)

	// Só com a senha, ninguém cadastra de novo: nem o invasor, nem o dono.
	if _, why := signUp(key(), false); why != enroll.StepUpRequired {
		t.Fatalf("nova matrícula sem o passo a mais: %q", why)
	}
	// e a chave do aparelho revogado continua presa a ele: nem com o passo a mais ela volta
	if _, why := signUp(intruder, true); why != enroll.JKTAlreadyBound {
		t.Fatalf("a chave revogada do invasor, de novo: %q", why)
	}

	// Passo 3: o dono, com a conta recuperada no provedor de login e o passo a mais, cadastra o aparelho dele.
	if _, why := signUp(owner, true); why != "" {
		t.Fatalf("matrícula do dono com o passo a mais: %s", why)
	}
	state("depois da matrícula do dono", false, true, false, true)
}
