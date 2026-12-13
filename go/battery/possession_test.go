// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package battery

// Ataques ao gate de posse que a rastreabilidade marcava sem caso: passkey cadastrada como persistência (ST-14),
// step-up reaproveitado para outra operação (ST-15) e cookie de sessão usado antes ou fora do vínculo DBSC
// (ST-16, ST-492). Cada caso chama a API pública de go/passkey e go/dbsc, o mesmo código do gate.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"
	"time"

	"possessiosec.com/possessio/go/dbsc"
	"possessiosec.com/possessio/go/passkey"
)

func posJKT(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

type posClock struct{ now time.Time }

func (c *posClock) Now() time.Time { return c.now }

func posChallenges(t *testing.T) (*passkey.Challenges, *posClock) {
	t.Helper()
	c := &posClock{time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	ch, err := passkey.NewChallenges(passkey.NewMemoryStore(), c.Now, passkey.DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	return ch, c
}

// posVerifier é um WebAuthn falso que aceita a asserção do desafio emitido, com verificação do usuário.
func posVerifier(issued passkey.Issued) passkey.Verifier {
	return func(stored []byte) (passkey.WebAuthnResult, error) {
		return passkey.WebAuthnResult{Valid: base64.RawURLEncoding.EncodeToString(stored) == issued.Challenge, UserVerified: true}, nil
	}
}

func posOp(fields ...passkey.Field) string {
	h, err := passkey.OperationHash("POST", "/v1/transfers", fields)
	if err != nil {
		panic(err)
	}
	return h
}

// ---- DBSC: JWT de registro assinado à mão, como o navegador ----

func posEC() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func posB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func posRegistrationJWT(k *ecdsa.PrivateKey, challenge string, iat int64) string {
	raw, err := k.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	jwk := `{"kty":"EC","crv":"P-256","x":"` + posB64(raw[1:33]) + `","y":"` + posB64(raw[33:]) + `"}`
	in := posB64([]byte(`{"alg":"ES256","typ":"dbsc+jwt"}`)) + "." +
		posB64([]byte(`{"jti":"`+challenge+`","iat":`+strconv.FormatInt(iat, 10)+`,"key":`+jwk+`}`))
	h := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + posB64(sig)
}

func posDBSC(t *testing.T) (*dbsc.Server, *posClock) {
	t.Helper()
	c := &posClock{time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	s, err := dbsc.New(dbsc.Config{Clock: c.Now, CookieKey: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

func posReason(err error) string {
	var e *dbsc.Error
	if errors.As(err, &e) {
		return string(e.Reason)
	}
	if err == nil {
		return "aceito"
	}
	return err.Error()
}

func init() {
	const victimCookie = "app-session-da-vitima"
	register(
		// ---- ST-15: step-up reaproveitado ----
		Case{ID: "BAT-POS-01", Module: "gate-posse", Attack: "reusar a asserção de step-up de uma transferência de 100 para confirmar outra de 9999", Threat: "ST-15, BK-W12",
			Expected: "OPERATION_MISMATCH, desafio consumido",
			Run: func(t *testing.T) (string, bool) {
				ch, _ := posChallenges(t)
				small, big := posOp(passkey.Field{Name: "amount", Value: "100"}), posOp(passkey.Field{Name: "amount", Value: "9999"})
				i, _ := ch.Issue(passkey.StepUp, posJKT("vitima"), small)
				o := ch.Deliver(i.Challenge, posJKT("vitima"), big, posVerifier(i))
				again := ch.Deliver(i.Challenge, posJKT("vitima"), small, posVerifier(i))
				return o.String() + ", depois " + again.String(), o == passkey.OperationMismatch && again == passkey.Replayed
			}},
		Case{ID: "BAT-POS-02", Module: "gate-posse", Attack: "entregar a asserção de step-up da vítima com o proof DPoP da chave do atacante", Threat: "ST-15, BK-W12",
			Expected: "JKT_MISMATCH",
			Run: func(t *testing.T) (string, bool) {
				ch, _ := posChallenges(t)
				op := posOp(passkey.Field{Name: "amount", Value: "100"})
				i, _ := ch.Issue(passkey.StepUp, posJKT("vitima"), op)
				o := ch.Deliver(i.Challenge, posJKT("atacante"), op, posVerifier(i))
				return o.String(), o == passkey.JKTMismatch
			}},
		Case{ID: "BAT-POS-03", Module: "gate-posse", Attack: "repetir a mesma asserção de step-up aceita (replay da confirmação)", Threat: "ST-15, BK-W12",
			Expected: "REPLAYED",
			Run: func(t *testing.T) (string, bool) {
				ch, _ := posChallenges(t)
				op := posOp(passkey.Field{Name: "amount", Value: "100"})
				i, _ := ch.Issue(passkey.StepUp, posJKT("vitima"), op)
				first := ch.Deliver(i.Challenge, posJKT("vitima"), op, posVerifier(i))
				o := ch.Deliver(i.Challenge, posJKT("vitima"), op, posVerifier(i))
				return first.String() + ", depois " + o.String(), first == passkey.OK && o == passkey.Replayed
			}},
		Case{ID: "BAT-POS-04", Module: "gate-posse", Attack: "entregar a asserção de step-up depois da validade do desafio", Threat: "ST-15, BK-W12",
			Expected: "EXPIRED",
			Run: func(t *testing.T) (string, bool) {
				ch, c := posChallenges(t)
				op := posOp(passkey.Field{Name: "amount", Value: "100"})
				i, _ := ch.Issue(passkey.StepUp, posJKT("vitima"), op)
				c.now = c.now.Add(passkey.DefaultTTL)
				o := ch.Deliver(i.Challenge, posJKT("vitima"), op, posVerifier(i))
				return o.String(), o == passkey.Expired
			}},
		// ---- ST-14: passkey como persistência ----
		Case{ID: "BAT-POS-05", Module: "gate-posse", Attack: "com a sessão roubada, cadastrar passkey usando um step-up aceito para uma transferência", Threat: "ST-14, BK-W20",
			Expected: "STEP_UP_REQUIRED",
			Run: func(t *testing.T) (string, bool) {
				ch, _ := posChallenges(t)
				op := posOp(passkey.Field{Name: "amount", Value: "1"})
				i, _ := ch.Issue(passkey.StepUp, posJKT("vitima"), op)
				o := ch.Deliver(i.Challenge, posJKT("vitima"), op, posVerifier(i))
				_, err := passkey.ApproveRegistration("user-1", "device-1", true, o, op)
				var pe *passkey.Error
				if !errors.As(err, &pe) {
					return "aceito", false
				}
				return pe.Reason.String(), o == passkey.OK && pe.Reason == passkey.StepUpRequired
			}},
		Case{ID: "BAT-POS-06", Module: "gate-posse", Attack: "cadastrar passkey de uma sessão em aparelho não cadastrado (token roubado usado de outro aparelho)", Threat: "ST-14, BK-W20",
			Expected: "DEVICE_NOT_REGISTERED",
			Run: func(t *testing.T) (string, bool) {
				reg, _ := passkey.RegistrationOperationHash("user-1", "aparelho-do-atacante")
				_, err := passkey.ApproveRegistration("user-1", "aparelho-do-atacante", false, passkey.OK, reg)
				var pe *passkey.Error
				if !errors.As(err, &pe) {
					return "aceito", false
				}
				return pe.Reason.String(), pe.Reason == passkey.DeviceNotRegistered
			}},
		Case{ID: "BAT-POS-07", Module: "gate-posse", Attack: "aprovar o cadastro com o step-up de cadastro de outro usuário ou de outro aparelho", Threat: "ST-14, BK-W20",
			Expected: "STEP_UP_REQUIRED nos dois",
			Run: func(t *testing.T) (string, bool) {
				otherUser, _ := passkey.RegistrationOperationHash("user-2", "device-1")
				otherDevice, _ := passkey.RegistrationOperationHash("user-1", "device-2")
				_, e1 := passkey.ApproveRegistration("user-1", "device-1", true, passkey.OK, otherUser)
				_, e2 := passkey.ApproveRegistration("user-1", "device-1", true, passkey.OK, otherDevice)
				return posReason(e1) + ", " + posReason(e2), e1 != nil && e2 != nil
			}},
		// ---- ST-16, ST-492: cookie antes ou fora do vínculo ----
		Case{ID: "BAT-POS-08", Module: "gate-posse", Attack: "usar o cookie da aplicação roubado, sem o cookie curto, depois que a vítima vinculou a sessão", Threat: "ST-16",
			Expected: "REFRESH_REQUIRED (nunca autoriza)",
			Run: func(t *testing.T) (string, bool) {
				s, c := posDBSC(t)
				o, _ := s.OfferRegistration("user-1", victimCookie)
				if _, err := s.Register(posRegistrationJWT(posEC(), o.Challenge, c.now.Unix()), dbsc.Hardware); err != nil {
					return "controle: " + posReason(err), false
				}
				a, err := s.Authorize(victimCookie, "")
				return string(a.Status), err == nil && a.Status == dbsc.RefreshRequired
			}},
		Case{ID: "BAT-POS-09", Module: "gate-posse", Attack: "com o cookie roubado e uma segunda oferta de registro, vincular a chave do atacante por cima da sessão da vítima", Threat: "ST-16, ST-492, BK-D22",
			Expected: "ALREADY_BOUND; a sessão da vítima segue com a chave dela",
			Run: func(t *testing.T) (string, bool) {
				s, c := posDBSC(t)
				o1, _ := s.OfferRegistration("user-1", victimCookie)
				o2, _ := s.OfferRegistration("user-1", victimCookie)
				r1, err := s.Register(posRegistrationJWT(posEC(), o1.Challenge, c.now.Unix()), dbsc.Hardware)
				if err != nil {
					return "controle: " + posReason(err), false
				}
				_, err = s.Register(posRegistrationJWT(posEC(), o2.Challenge, c.now.Unix()), dbsc.Hardware)
				a, aerr := s.Authorize(victimCookie, r1.Cookie.Value)
				return posReason(err) + ", vítima " + string(a.Status),
					posReason(err) == string(dbsc.AlreadyBound) && aerr == nil && a.Status == dbsc.Authorized && a.Session.ID == r1.Session.ID
			}},
		Case{ID: "BAT-POS-10", Module: "gate-posse", Attack: "apresentar o cookie curto da sessão do atacante junto do cookie da aplicação da vítima", Threat: "ST-16",
			Expected: "REFRESH_REQUIRED",
			Run: func(t *testing.T) (string, bool) {
				s, c := posDBSC(t)
				ov, _ := s.OfferRegistration("user-1", victimCookie)
				if _, err := s.Register(posRegistrationJWT(posEC(), ov.Challenge, c.now.Unix()), dbsc.Hardware); err != nil {
					return "controle: " + posReason(err), false
				}
				oa, _ := s.OfferRegistration("user-9", "app-session-do-atacante")
				ra, err := s.Register(posRegistrationJWT(posEC(), oa.Challenge, c.now.Unix()), dbsc.Hardware)
				if err != nil {
					return "controle: " + posReason(err), false
				}
				a, err := s.Authorize(victimCookie, ra.Cookie.Value)
				return string(a.Status), err == nil && a.Status == dbsc.RefreshRequired
			}},
		Case{ID: "BAT-POS-11", Module: "gate-posse", Attack: "reusar o desafio de registro DBSC já consumido para vincular outra chave", Threat: "ST-492",
			Expected: "CHALLENGE",
			Run: func(t *testing.T) (string, bool) {
				s, c := posDBSC(t)
				o, _ := s.OfferRegistration("user-1", victimCookie)
				if _, err := s.Register(posRegistrationJWT(posEC(), o.Challenge, c.now.Unix()), dbsc.Hardware); err != nil {
					return "controle: " + posReason(err), false
				}
				_, err := s.Register(posRegistrationJWT(posEC(), o.Challenge, c.now.Unix()), dbsc.Hardware)
				return posReason(err), posReason(err) == string(dbsc.Challenge)
			}},
	)
}
