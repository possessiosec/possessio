// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package conformance checks the suite against the normative clauses of the standards it implements, with the
// standard as the oracle (spec/suite/conformance.md, S-0039). Every clause in spec/conformance/clauses.json has a
// status: "tested" clauses have a check here, "deviation" and "not_applicable" carry a reason. A clause without a
// check, or a check without a clause, fails the build (BK-CF10..CF14).
package conformance

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/passkey"
	"possessiosec.com/possessio/go/server"
)

type clause struct {
	ID        string `json:"id"`
	Source    string `json:"source"`
	Section   string `json:"section"`
	Level     string `json:"level"`
	Component string `json:"component"`
	Status    string `json:"status"`
	Text      string `json:"text"`
	Reason    string `json:"reason"`
}

func catalog(t *testing.T) []clause {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "spec", "conformance", "clauses.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Version int      `json:"version"`
		Note    string   `json:"note"`
		Clauses []clause `json:"clauses"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		t.Fatal(err)
	}
	return f.Clauses
}

// --- helpers: a DPoP proof signed with a fresh P-256 key -------------------------------------------------

var b64 = base64.RawURLEncoding.EncodeToString

type signer struct {
	priv *ecdsa.PrivateKey
	jwk  map[string]any
}

func newSigner(t *testing.T) *signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pt, _ := k.PublicKey.Bytes()
	return &signer{k, map[string]any{"kty": "EC", "crv": "P-256", "x": b64(pt[1:33]), "y": b64(pt[33:])}}
}

func (s *signer) sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	in := b64(hb) + "." + b64(cb)
	h := sha256.Sum256([]byte(in))
	r, ss, err := ecdsa.Sign(rand.Reader, s.priv, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	return in + "." + b64(sig)
}

var now = time.Unix(1_800_000_000, 0)

func clock() time.Time { return now }

const htu = "https://api.example.com/v1/accounts"

func (s *signer) header() map[string]any {
	return map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": s.jwk}
}

func claims(extra ...any) map[string]any {
	c := map[string]any{"htm": "GET", "htu": htu, "iat": now.Unix(), "jti": "jti-" + randomID()}
	for i := 0; i+1 < len(extra); i += 2 {
		if extra[i+1] == nil {
			delete(c, extra[i].(string))
			continue
		}
		c[extra[i].(string)] = extra[i+1]
	}
	return c
}

func randomID() string {
	b := make([]byte, 9)
	_, _ = rand.Read(b)
	return b64(b)
}

type nonces map[string]bool

func (n nonces) IsValid(s string) bool { return n[s] }

func validator(requireNonce bool) *server.Validator {
	c := server.ValidatorConfig{Clock: clock}
	if requireNonce {
		c.RequireNonce, c.Nonces = true, nonces{"n-1": true}
	}
	return server.NewValidator(c)
}

func reason(err error) string {
	var pe *server.ProofError
	if errors.As(err, &pe) {
		return string(pe.Reason)
	}
	var te *server.TokenError
	if errors.As(err, &te) {
		return te.Reason
	}
	var be *server.BindingError
	if errors.As(err, &be) {
		return be.Reason
	}
	if err == nil {
		return "OK"
	}
	return "other: " + err.Error()
}

func expect(t *testing.T, got error, want string) {
	t.Helper()
	if r := reason(got); r != want {
		t.Fatalf("got %s, want %s", r, want)
	}
}

func check(v *server.Validator, proofs []string, method, u string, token, jkt *string) error {
	_, err := v.Validate(server.DPoPRequest{DPoP: proofs, Method: method, HTU: u, AccessToken: token, ExpectedJKT: jkt})
	return err
}

// --- access tokens ---------------------------------------------------------------------------------------

func tokenVerifier(t *testing.T, s *signer) *server.TokenVerifier {
	t.Helper()
	key := server.AssertionKey{Kid: "idp-1", Priv: s.priv}
	return &server.TokenVerifier{Keys: server.NewJwksResolver(func() (string, error) { return key.PublicJWKS(), nil }, time.Minute, clock),
		Issuer: "https://idp.example.com", Audience: "https://api.example.com", Clock: clock}
}

func token(t *testing.T, s *signer, alg string, extra ...any) string {
	t.Helper()
	c := map[string]any{"iss": "https://idp.example.com", "aud": "https://api.example.com", "sub": "alice",
		"iat": now.Unix(), "exp": now.Unix() + 300}
	for i := 0; i+1 < len(extra); i += 2 {
		c[extra[i].(string)] = extra[i+1]
	}
	return s.sign(t, map[string]any{"alg": alg, "kid": "idp-1", "typ": "JWT"}, c)
}

// --- the checks, one per tested clause -------------------------------------------------------------------

var checks = map[string]func(t *testing.T){
	"RFC9449-4.2-typ": func(t *testing.T) {
		s := newSigner(t)
		h := s.header()
		h["typ"] = "JWT"
		expect(t, check(validator(false), []string{s.sign(t, h, claims())}, "GET", htu, nil, nil), "TYP")
		expect(t, check(validator(false), []string{s.sign(t, s.header(), claims())}, "GET", htu, nil, nil), "OK")
	},
	"RFC9449-4.2-alg-asymmetric": func(t *testing.T) {
		s := newSigner(t)
		for _, alg := range []string{"none", "HS256"} {
			h := s.header()
			h["alg"] = alg
			expect(t, check(validator(false), []string{s.sign(t, h, claims())}, "GET", htu, nil, nil), "ALG")
		}
	},
	"RFC9449-4.2-jwk-public": func(t *testing.T) {
		s := newSigner(t)
		h := s.header()
		priv := map[string]any{}
		for k, v := range s.jwk {
			priv[k] = v
		}
		raw, err := s.priv.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		priv["d"] = b64(raw)
		h["jwk"] = priv
		expect(t, check(validator(false), []string{s.sign(t, h, claims())}, "GET", htu, nil, nil), "JWK")
	},
	"RFC9449-4.3-single-proof": func(t *testing.T) {
		s := newSigner(t)
		p := s.sign(t, s.header(), claims())
		expect(t, check(validator(false), []string{p, p}, "GET", htu, nil, nil), "MULTIPLE")
		expect(t, check(validator(false), nil, "GET", htu, nil, nil), "MISSING")
	},
	"RFC9449-4.3-signature": func(t *testing.T) {
		s, other := newSigner(t), newSigner(t)
		p := other.sign(t, s.header(), claims()) // header carries s's key, signed by another key
		expect(t, check(validator(false), []string{p}, "GET", htu, nil, nil), "SIGNATURE")
	},
	"RFC9449-4.3-htm": func(t *testing.T) {
		s := newSigner(t)
		expect(t, check(validator(false), []string{s.sign(t, s.header(), claims())}, "POST", htu, nil, nil), "HTM")
	},
	"RFC9449-4.3-htu": func(t *testing.T) {
		s := newSigner(t)
		expect(t, check(validator(false), []string{s.sign(t, s.header(), claims())}, "GET", htu+"?page=2#x", nil, nil), "OK")
		expect(t, check(validator(false), []string{s.sign(t, s.header(), claims("htu", htu+"?q=1"))}, "GET", htu, nil, nil), "OK")
		expect(t, check(validator(false), []string{s.sign(t, s.header(), claims())}, "GET", "https://api.example.com/v1/other", nil, nil), "HTU")
	},
	"RFC9449-4.3-htu-normalization": func(t *testing.T) {
		s := newSigner(t)
		p := s.sign(t, s.header(), claims("htu", "HTTPS://API.Example.COM:443/v1/accounts"))
		expect(t, check(validator(false), []string{p}, "GET", htu, nil, nil), "OK")
	},
	"RFC9449-4.3-iat-window": func(t *testing.T) {
		s := newSigner(t)
		for _, iat := range []int64{now.Unix() - 3600, now.Unix() + 3600} {
			expect(t, check(validator(false), []string{s.sign(t, s.header(), claims("iat", iat))}, "GET", htu, nil, nil), "IAT")
		}
	},
	"RFC9449-4.3-nonce": func(t *testing.T) {
		s := newSigner(t)
		expect(t, check(validator(true), []string{s.sign(t, s.header(), claims())}, "GET", htu, nil, nil), "NONCE")
		expect(t, check(validator(true), []string{s.sign(t, s.header(), claims("nonce", "stale"))}, "GET", htu, nil, nil), "NONCE")
		expect(t, check(validator(true), []string{s.sign(t, s.header(), claims("nonce", "n-1"))}, "GET", htu, nil, nil), "OK")
	},
	"RFC9449-4.3-ath": func(t *testing.T) {
		s := newSigner(t)
		tok := "access-token-value"
		sum := sha256.Sum256([]byte(tok))
		good := s.sign(t, s.header(), claims("ath", b64(sum[:])))
		expect(t, check(validator(false), []string{good}, "GET", htu, &tok, nil), "OK")
		expect(t, check(validator(false), []string{s.sign(t, s.header(), claims("ath", b64(make([]byte, 32))))}, "GET", htu, &tok, nil), "ATH")
		expect(t, check(validator(false), []string{s.sign(t, s.header(), claims())}, "GET", htu, &tok, nil), "ATH")
	},
	"RFC9449-4.3-jkt": func(t *testing.T) {
		s := newSigner(t)
		jkt, _ := server.Thumbprint(s.jwk)
		wrong := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		expect(t, check(validator(false), []string{s.sign(t, s.header(), claims())}, "GET", htu, nil, &jkt), "OK")
		expect(t, check(validator(false), []string{s.sign(t, s.header(), claims())}, "GET", htu, nil, &wrong), "JKT_MISMATCH")
	},
	"RFC9449-11.1-jti-replay": func(t *testing.T) {
		s := newSigner(t)
		v := validator(false)
		p := s.sign(t, s.header(), claims())
		expect(t, check(v, []string{p}, "GET", htu, nil, nil), "OK")
		expect(t, check(v, []string{p}, "GET", htu, nil, nil), "JTI")
	},
	"RFC9449-7.1-www-authenticate": func(t *testing.T) {
		for r, want := range map[server.ProofReason]string{
			server.ProofNonce: `DPoP error="use_dpop_nonce"`, server.ProofSignature: `DPoP error="invalid_dpop_proof"`,
			server.ProofHTU: `DPoP error="invalid_dpop_proof"`,
		} {
			got := (&server.ProofError{Reason: r}).WWWAuthenticate()
			if !strings.HasPrefix(got, want) || !strings.Contains(got, `algs="ES384 ES256"`) {
				t.Fatalf("%s: %s", r, got)
			}
		}
	},
	"RFC9449-7.2-no-bearer-downgrade": func(t *testing.T) {
		bearer, jkt := "Bearer", "jkt-value"
		_, err := server.CheckTokenBinding(map[string]any{"jkt": jkt}, &bearer, &jkt, nil)
		expect(t, err, "DOWNGRADE")
	},
	"RFC7515-4.1.11-crit": func(t *testing.T) {
		s := newSigner(t)
		h := s.header()
		h["crit"] = []string{"exp-ext"}
		h["exp-ext"] = true
		expect(t, check(validator(false), []string{s.sign(t, h, claims())}, "GET", htu, nil, nil), "MALFORMED")
	},
	"RFC7638-3.1-example": func(t *testing.T) {
		// RFC 7638 §3.1 example key and its published thumbprint (also used by golang.org/x/crypto/acme tests).
		n := "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn6" +
			"4tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n9" +
			"1CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
		got, err := server.Thumbprint(map[string]any{"kty": "RSA", "n": n, "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"})
		if err != nil || got != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
			t.Fatalf("thumbprint %q %v", got, err)
		}
	},
	"RFC7638-3.2-required-members": func(t *testing.T) {
		s := newSigner(t)
		a, _ := server.Thumbprint(s.jwk)
		withExtra := map[string]any{"kid": "k", "alg": "ES256", "use": "sig"}
		for k, v := range s.jwk {
			withExtra[k] = v
		}
		b, _ := server.Thumbprint(withExtra)
		pt, _ := s.priv.PublicKey.Bytes()
		canon := `{"crv":"P-256","kty":"EC","x":"` + b64(pt[1:33]) + `","y":"` + b64(pt[33:]) + `"}`
		sum := sha256.Sum256([]byte(canon))
		if a != b || a != b64(sum[:]) {
			t.Fatalf("thumbprint depends on optional members or member order: %s %s", a, b)
		}
	},
	"RFC8705-3.1-x5t-s256": func(t *testing.T) {
		der := selfSigned(t)
		sum := sha256.Sum256(der)
		if got := server.X5tS256(der); got != b64(sum[:]) {
			t.Fatalf("x5t#S256 %s", got)
		}
	},
	"RFC8705-3-binding": func(t *testing.T) {
		x := server.X5tS256(selfSigned(t))
		other := server.X5tS256(selfSigned(t))
		bearer := "Bearer"
		r, err := server.CheckTokenBinding(map[string]any{"x5t#S256": x}, &bearer, nil, &x)
		if err != nil || r != server.MTLS {
			t.Fatalf("matching certificate: %v %v", r, err)
		}
		_, err = server.CheckTokenBinding(map[string]any{"x5t#S256": x}, &bearer, nil, &other)
		expect(t, err, "CERTIFICATE_MISMATCH")
		_, err = server.CheckTokenBinding(map[string]any{"x5t#S256": x}, &bearer, nil, nil)
		expect(t, err, "MISSING_CERTIFICATE")
	},
	"RFC8725-3.1-alg-allowlist": func(t *testing.T) {
		s := newSigner(t)
		v := tokenVerifier(t, s)
		if _, err := v.Verify(token(t, s, "ES256")); err != nil {
			t.Fatalf("valid token: %v", err)
		}
		for _, alg := range []string{"none", "HS256"} {
			_, err := v.Verify(token(t, s, alg))
			expect(t, err, "ALG")
		}
	},
	"RFC8725-3.9-audience": func(t *testing.T) {
		s := newSigner(t)
		_, err := tokenVerifier(t, s).Verify(token(t, s, "ES256", "aud", "https://other.example.com"))
		expect(t, err, "AUDIENCE")
	},
	"RFC7519-4.1.4-exp": func(t *testing.T) {
		s := newSigner(t)
		_, err := tokenVerifier(t, s).Verify(token(t, s, "ES256", "exp", now.Unix()-10))
		expect(t, err, "EXPIRED")
	},
	"RFC7519-4.1.5-nbf": func(t *testing.T) {
		s := newSigner(t)
		_, err := tokenVerifier(t, s).Verify(token(t, s, "ES256", "nbf", now.Unix()+600))
		expect(t, err, "NOT_YET_VALID")
	},
	"RFC7636-B-example": func(t *testing.T) {
		c, err := passkey.ChallengeS256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
		if err != nil || c != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
			t.Fatalf("S256 %q %v", c, err)
		}
	},
	"RFC7636-4.1-verifier-format": func(t *testing.T) {
		for _, v := range []string{strings.Repeat("a", 42), strings.Repeat("a", 129), strings.Repeat("a", 42) + "+"} {
			if passkey.IsValidVerifier(v) {
				t.Fatalf("%q accepted", v)
			}
		}
		if !passkey.IsValidVerifier(strings.Repeat("A-._~", 9)) {
			t.Fatal("unreserved characters refused")
		}
	},
	"RFC7636-4.2-no-plain": func(t *testing.T) {
		v := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		if passkey.VerifyPKCE(v, v) {
			t.Fatal("plain challenge accepted")
		}
	},
	"WebAuthn3-6.1-flags": func(t *testing.T) {
		ad := make([]byte, 37)
		for bit, want := range map[byte]passkey.AuthenticatorFlags{
			0x01: {UserPresent: true}, 0x04: {UserVerified: true}, 0x08: {BackupEligible: true}, 0x10: {BackupState: true},
		} {
			ad[32] = bit
			if f, err := passkey.ParseAuthenticatorFlags(ad); err != nil || f != want {
				t.Fatalf("bit %#x: %+v %v", bit, f, err)
			}
		}
	},
	"WebAuthn3-6.1.3-bs-needs-be": func(t *testing.T) {
		if passkey.NewRiskSignals(passkey.AuthenticatorFlags{BackupState: true}, "", 0, false).FlagsConsistent() {
			t.Fatal("BS without BE accepted as consistent")
		}
		if !passkey.NewRiskSignals(passkey.AuthenticatorFlags{BackupEligible: true, BackupState: true}, "", 0, false).FlagsConsistent() {
			t.Fatal("BE and BS refused")
		}
	},
	"WebAuthn3-6.1-length": func(t *testing.T) {
		if _, err := passkey.ParseAuthenticatorFlags(make([]byte, 36)); err == nil {
			t.Fatal("36 bytes accepted")
		}
	},
}

func selfSigned(t *testing.T) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "device.example.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestCatalogIsComplete: every clause has a valid status, every tested clause a check, every check a clause
// (BK-CF11, BK-CF12); deviations and inapplicable clauses carry a reason (BK-CF13).
func TestCatalogIsComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range catalog(t) {
		if c.ID == "" || seen[c.ID] {
			t.Fatalf("clause id %q missing or repeated", c.ID)
		}
		seen[c.ID] = true
		if c.Source == "" || c.Section == "" || c.Level == "" {
			t.Errorf("%s: source, section and level are required", c.ID)
		}
		switch c.Status {
		case "tested":
			if checks[c.ID] == nil {
				t.Errorf("%s: tested but has no check", c.ID)
			}
			if c.Text == "" {
				t.Errorf("%s: tested clause needs its paraphrase", c.ID)
			}
		case "deviation", "not_applicable":
			if len(c.Reason) < 20 {
				t.Errorf("%s: %s needs a reason", c.ID, c.Status)
			}
			if checks[c.ID] != nil {
				t.Errorf("%s: %s but has a check; mark it tested", c.ID, c.Status)
			}
		default:
			t.Errorf("%s: status %q", c.ID, c.Status)
		}
	}
	for id := range checks {
		if !seen[id] {
			t.Errorf("check %s has no clause in the catalog", id)
		}
	}
}

// TestClauses runs one subtest per tested clause, named by the clause id (BK-CF10).
func TestClauses(t *testing.T) {
	for _, c := range catalog(t) {
		if c.Status != "tested" || checks[c.ID] == nil {
			continue
		}
		t.Run(c.ID, checks[c.ID])
	}
}
