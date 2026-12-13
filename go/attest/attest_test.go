// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// BK-B15..B19 contra spec/vectors/attestation.json (cadeias sintéticas, raízes de teste injetadas) e os vínculos
// de spec/vectors/vectors.json.

type vectors struct {
	Binding   struct{ Challenge, JKT, SPKI, ClientDataHash string } `json:"binding"`
	VerifyAt  int64                                                 `json:"verifyAt"`
	AppAttest struct {
		TeamID, BundleID, Root, OtherRoot, KeyIDHex string
		Cases                                       []struct {
			Name, AttestationObject, KeyID, Expect string
			AllowDevelopment                       bool
		}
	} `json:"appAttest"`
	KeyAttestation struct {
		Root  string
		Cases []struct {
			Name, Expect, SecurityLevel, PublicKeySpki, VerifiedBootState string
			Chain                                                         []string
			AllowSoftware                                                 bool
			DeviceLocked                                                  *bool
		}
	} `json:"keyAttestation"`
}

func load(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", "spec", "vectors", name)))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

func vec(t *testing.T) *vectors {
	var v vectors
	load(t, "attestation.json", &v)
	return &v
}

func b64u(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func cert(t *testing.T, s string) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(b64u(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (v *vectors) at() time.Time { return time.Unix(v.VerifyAt, 0) }

func (v *vectors) hash(t *testing.T) []byte {
	h, err := ClientDataHash(v.Binding.Challenge, v.Binding.JKT, v.Binding.SPKI)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func reason(err error) string { return string(ReasonOf(err)) }

func TestBindingMatchesSharedVectors(t *testing.T) {
	var shared struct {
		AttestBinding []struct{ Challenge, JKT, SPKI, ClientDataHash string } `json:"attestBinding"`
	}
	load(t, "vectors.json", &shared)
	if len(shared.AttestBinding) == 0 {
		t.Fatal("sem vetores de vínculo")
	}
	for _, c := range shared.AttestBinding {
		got, err := ClientDataHash(c.Challenge, c.JKT, c.SPKI)
		if err != nil || !bytes.Equal(got, b64u(t, c.ClientDataHash)) {
			t.Fatalf("vínculo %+v: %x %v", c, got, err)
		}
	}
	v := vec(t)
	if !bytes.Equal(v.hash(t), b64u(t, v.Binding.ClientDataHash)) {
		t.Fatal("clientDataHash do arquivo de atestação")
	}
}

func TestBindingRefusesNonBase64urlInputs(t *testing.T) {
	for _, in := range [][3]string{{"a.b", "jkt", ""}, {"abc", "j+t", ""}, {"", "jkt", ""}, {"abc", "jkt", "a/b"}} {
		if _, err := ClientDataHash(in[0], in[1], in[2]); err == nil {
			t.Fatalf("%v aceito", in)
		}
	}
}

func TestAppAttestCases(t *testing.T) {
	v := vec(t)
	root := cert(t, v.AppAttest.Root)
	if len(v.AppAttest.Cases) < 20 {
		t.Fatalf("só %d casos", len(v.AppAttest.Cases))
	}
	for _, c := range v.AppAttest.Cases {
		t.Run(c.Name, func(t *testing.T) {
			ver, err := NewAppAttestVerifier(AppAttestConfig{TeamID: v.AppAttest.TeamID, BundleID: v.AppAttest.BundleID,
				Roots: []*x509.Certificate{root}, AllowDevelopment: c.AllowDevelopment})
			if err != nil {
				t.Fatal(err)
			}
			r, err := ver.Verify(b64u(t, c.AttestationObject), c.KeyID, v.hash(t), v.at())
			if c.Expect != "ok" {
				if reason(err) != c.Expect {
					t.Fatalf("esperava %s, veio %v", c.Expect, err)
				}
				if strings.Contains(err.Error(), c.KeyID) {
					t.Fatal("a mensagem carrega evidência")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := Production
			if c.AllowDevelopment {
				want = Development
			}
			pt, _ := UncompressedPoint(r.PublicKey)
			sum := sha256.Sum256(pt)
			if r.KeyID != c.KeyID || r.Environment != want || string(r.Receipt) != "possessio test receipt" || hex.EncodeToString(sum[:]) != v.AppAttest.KeyIDHex {
				t.Fatalf("resultado %+v", r)
			}
		})
	}
}

func TestAppAttestRefusesWrongClientDataHashKeyIDAndTime(t *testing.T) {
	v := vec(t)
	valid := v.AppAttest.Cases[0]
	obj, keyID := b64u(t, valid.AttestationObject), valid.KeyID
	mk := func(root, bundle string) *AppAttestVerifier {
		ver, err := NewAppAttestVerifier(AppAttestConfig{TeamID: v.AppAttest.TeamID, BundleID: bundle, Roots: []*x509.Certificate{cert(t, root)}})
		if err != nil {
			t.Fatal(err)
		}
		return ver
	}
	ver := mk(v.AppAttest.Root, v.AppAttest.BundleID)
	other, _ := ClientDataHash("b3RoZXI", v.Binding.JKT, "")
	check := func(want Reason, err error) {
		t.Helper()
		if ReasonOf(err) != want {
			t.Fatalf("esperava %s, veio %v", want, err)
		}
	}
	_, err := ver.Verify(obj, keyID, other, v.at())
	check(Nonce, err)
	_, err = ver.Verify(obj, base64.StdEncoding.EncodeToString(make([]byte, 32)), v.hash(t), v.at())
	check(KeyID, err)
	_, err = ver.Verify(obj, "not base64!", v.hash(t), v.at())
	check(KeyID, err)
	_, err = ver.Verify(obj, keyID, v.hash(t), time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC))
	check(Chain, err)
	// a outra raiz de teste, configurada no lugar da certa, não serve (BK-B18)
	_, err = mk(v.AppAttest.OtherRoot, v.AppAttest.BundleID).Verify(obj, keyID, v.hash(t), v.at())
	check(Chain, err)
	_, err = mk(v.AppAttest.Root, "com.example.other").Verify(obj, keyID, v.hash(t), v.at())
	check(RPID, err)
	// keyId sem preenchimento também é aceito, como o decodificador padrão
	if _, err := ver.Verify(obj, strings.TrimRight(keyID, "="), v.hash(t), v.at()); err != nil {
		t.Fatal(err)
	}
	if _, err := ver.Verify(obj, keyID, v.hash(t)[:31], v.at()); err == nil || ReasonOf(err) != "" {
		t.Fatal("clientDataHash curto é erro de uso, não recusa")
	}
}

func TestAppAttestRefusesOversizedAndTruncatedObjects(t *testing.T) {
	v := vec(t)
	ver, _ := NewAppAttestVerifier(AppAttestConfig{TeamID: v.AppAttest.TeamID, BundleID: v.AppAttest.BundleID,
		Roots: []*x509.Certificate{cert(t, v.AppAttest.Root)}})
	obj, keyID := b64u(t, v.AppAttest.Cases[0].AttestationObject), v.AppAttest.Cases[0].KeyID
	for _, cut := range []int{0, 1, 10, len(obj) / 2, len(obj) - 1} {
		if _, err := ver.Verify(obj[:cut], keyID, v.hash(t), v.at()); ReasonOf(err) != Malformed {
			t.Fatalf("corte %d: %v", cut, err)
		}
	}
	if _, err := ver.Verify(make([]byte, MaxAppAttestObject+1), keyID, v.hash(t), v.at()); ReasonOf(err) != Malformed {
		t.Fatal(err)
	}
}

func TestConfigRefusesMissingRootsAndBadIDs(t *testing.T) {
	v := vec(t)
	root := cert(t, v.AppAttest.Root)
	for _, c := range []AppAttestConfig{{TeamID: "ABCDE12345", BundleID: "com.example.a"}, {TeamID: "", BundleID: "com.example.a", Roots: []*x509.Certificate{root}},
		{TeamID: "abcde12345", BundleID: "com.example.a", Roots: []*x509.Certificate{root}}, {TeamID: "ABCDE12345", BundleID: "a b", Roots: []*x509.Certificate{root}}} {
		if _, err := NewAppAttestVerifier(c); err == nil {
			t.Fatalf("%+v aceito", c)
		}
	}
	if _, err := NewAndroidKeyVerifier(AndroidKeyConfig{}); err == nil {
		t.Fatal("sem raiz aceito")
	}
}

func TestKeyAttestationCases(t *testing.T) {
	v := vec(t)
	root := cert(t, v.KeyAttestation.Root)
	for _, c := range v.KeyAttestation.Cases {
		t.Run(c.Name, func(t *testing.T) {
			ver, err := NewAndroidKeyVerifier(AndroidKeyConfig{Roots: []*x509.Certificate{root}, AllowSoftware: c.AllowSoftware})
			if err != nil {
				t.Fatal(err)
			}
			var chain [][]byte
			for _, e := range c.Chain {
				chain = append(chain, b64u(t, e))
			}
			r, err := ver.Verify(chain, v.hash(t), v.at())
			if c.Expect != "ok" {
				if reason(err) != c.Expect {
					t.Fatalf("esperava %s, veio %v", c.Expect, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(r.SecurityLevel) != c.SecurityLevel || !bytes.Equal(r.SPKI, b64u(t, c.PublicKeySpki)) || string(r.VerifiedBootState) != c.VerifiedBootState ||
				r.DeviceLocked == nil || c.DeviceLocked == nil || *r.DeviceLocked != *c.DeviceLocked || r.AttestationVersion != 200 {
				t.Fatalf("resultado %+v", r)
			}
		})
	}
}

// ST-573: âncoras só da configuração e cadeia na ordem enviada.
func TestKeyAttestationWithoutRootInEvidenceAndBadChains(t *testing.T) {
	v := vec(t)
	tee := v.KeyAttestation.Cases[0]
	ver, _ := NewAndroidKeyVerifier(AndroidKeyConfig{Roots: []*x509.Certificate{cert(t, v.KeyAttestation.Root)}})
	noRoot := [][]byte{b64u(t, tee.Chain[0]), b64u(t, tee.Chain[1])}
	if r, err := ver.Verify(noRoot, v.hash(t), v.at()); err != nil || r.SecurityLevel != TrustedEnvironment {
		t.Fatal(r, err)
	}
	if _, err := ver.Verify(nil, v.hash(t), v.at()); ReasonOf(err) != Malformed {
		t.Fatal(err)
	}
	if _, err := ver.Verify([][]byte{{1, 2, 3}}, v.hash(t), v.at()); ReasonOf(err) != Malformed {
		t.Fatal(err)
	}
	// a ordem enviada conta: intermediária antes da folha não fecha
	if _, err := ver.Verify([][]byte{noRoot[1], noRoot[0]}, v.hash(t), v.at()); err == nil {
		t.Fatal("ordem trocada aceita")
	}
	// a raiz de App Attest não é âncora da Key Attestation
	wrong, _ := NewAndroidKeyVerifier(AndroidKeyConfig{Roots: []*x509.Certificate{cert(t, v.AppAttest.Root)}})
	if _, err := wrong.Verify(noRoot, v.hash(t), v.at()); ReasonOf(err) != Chain {
		t.Fatal(err)
	}
}

func TestEveryReasonHasTheSpecCode(t *testing.T) {
	want := "challenge malformed format chain nonce rpId counter environment keyId securityLevel"
	var got []string
	for _, r := range Reasons {
		got = append(got, string(r))
	}
	if strings.Join(got, " ") != want {
		t.Fatal(got)
	}
	if (&Error{Reason: KeyID}).Error() != "atestação recusada: keyid" {
		t.Fatal((&Error{Reason: KeyID}).Error())
	}
}

func TestPinnedRootsLoad(t *testing.T) {
	a, err := AppleAppAttestationRoot()
	if err != nil || a.Subject.CommonName != "Apple App Attestation Root CA" {
		t.Fatal(a, err)
	}
	g, err := GoogleKeyAttestationRoots()
	if err != nil || len(g) != 2 {
		t.Fatal(err)
	}
	// Desde 10/04/2026 os aparelhos com provisionamento remoto só encadeiam na raiz EC P-384 do Google; sem ela,
	// a maioria dos Android novos seria recusada. Os antigos seguem na raiz RSA, então as duas ficam.
	if k, ok := g[1].PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P384() || !g[1].IsCA ||
		g[1].NotAfter.Year() < 2035 {
		t.Fatal("raiz EC P-384 do Google ausente ou trocada", g[1].Subject)
	}
	if _, ok := g[0].PublicKey.(*rsa.PublicKey); !ok {
		t.Fatal("raiz RSA do Google ausente", g[0].Subject)
	}
	if _, err := pinned(appleAppAttestationPEM, GoogleECSHA256); err == nil {
		t.Fatal("pin trocado aceito")
	}
	if _, err := pinned(appleAppAttestationPEM+appleAppAttestationPEM, AppleAppAttestationSHA256); err == nil {
		t.Fatal("PEM com sobra aceito")
	}
}

func TestChallengesAreSingleUseBoundAndShortLived(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	c, err := NewChallenges(clock, time.Minute, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewChallenges(clock, 6*time.Minute, 1); err == nil {
		t.Fatal("ttl longo aceito")
	}
	a, _ := c.Issue("jkt1")
	if err := c.Consume(a, "jkt2"); ReasonOf(err) != Challenge {
		t.Fatal("jkt de outra sessão aceito")
	}
	if err := c.Consume(a, "jkt1"); ReasonOf(err) != Challenge {
		t.Fatal("desafio reaproveitado depois de tentativa")
	}
	b, _ := c.Issue("jkt1")
	if err := c.Consume(b, "jkt1"); err != nil {
		t.Fatal(err)
	}
	d, _ := c.Issue("jkt1")
	now = now.Add(time.Minute)
	if err := c.Consume(d, "jkt1"); ReasonOf(err) != Challenge {
		t.Fatal("desafio vencido aceito")
	}
	_, _ = c.Issue("jkt1")
	_, _ = c.Issue("jkt1")
	if _, err := c.Issue("jkt1"); err == nil {
		t.Fatal("limite de pendentes ignorado")
	}
	if _, err := c.Issue("j.k"); err == nil {
		t.Fatal("jkt fora de base64url aceito")
	}
}

func TestVerifierConsumesChallengeAndRefusesUnconfiguredFormat(t *testing.T) {
	v := vec(t)
	at := v.at()
	ch, _ := NewChallenges(func() time.Time { return at }, time.Minute, 0)
	ch.generate = func() (string, error) { return v.Binding.Challenge, nil }
	app, _ := NewAppAttestVerifier(AppAttestConfig{TeamID: v.AppAttest.TeamID, BundleID: v.AppAttest.BundleID, Roots: []*x509.Certificate{cert(t, v.AppAttest.Root)}})
	f := &Verifier{Challenges: ch, AppAttest: app}
	e := Evidence{Format: "apple-appattest", Evidence: [][]byte{b64u(t, v.AppAttest.Cases[0].AttestationObject)}, KeyID: v.AppAttest.Cases[0].KeyID}
	if _, err := ch.Issue(v.Binding.JKT); err != nil {
		t.Fatal(err)
	}
	r, err := f.Verify(e, v.Binding.Challenge, v.Binding.JKT, v.Binding.SPKI, at)
	if err != nil || r.AppAttest == nil || r.AndroidKey != nil {
		t.Fatal(r, err)
	}
	if _, err := f.Verify(e, v.Binding.Challenge, v.Binding.JKT, v.Binding.SPKI, at); ReasonOf(err) != Challenge {
		t.Fatal("desafio usado duas vezes")
	}
	_, _ = ch.Issue(v.Binding.JKT)
	if _, err := f.Verify(Evidence{Format: "android-key"}, v.Binding.Challenge, v.Binding.JKT, v.Binding.SPKI, at); ReasonOf(err) != Format {
		t.Fatal("formato sem verificador aceito")
	}
	_, _ = ch.Issue(v.Binding.JKT)
	e.Evidence = append(e.Evidence, []byte{1})
	if _, err := f.Verify(e, v.Binding.Challenge, v.Binding.JKT, v.Binding.SPKI, at); ReasonOf(err) != Malformed {
		t.Fatal(err)
	}
}

func TestCBORProfile(t *testing.T) {
	ok := map[string][]byte{"int": {0x18, 0x18}, "neg": {0x20}, "bytes": {0x42, 1, 2}, "text": {0x62, 'o', 'k'}, "map": {0xa1, 0x01, 0x02}, "bytes-key": {0xa1, 0x41, 9, 0x01}}
	for n, b := range ok {
		if _, err := cborDecode(b); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	bad := map[string][]byte{"indefinite": {0x5f, 0x41, 1, 0xff}, "tag": {0xc1, 0x01}, "float": {0xf9, 0, 0}, "simple": {0xf5}, "dup": {0xa2, 1, 1, 1, 2},
		"trailing": {0x01, 0x01}, "utf8": {0x61, 0xff}, "array-key": {0xa1, 0x80, 0x01}, "huge-len": {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"short": {0x42, 1}}
	for n, b := range bad {
		if _, err := cborDecode(b); err == nil {
			t.Fatalf("%s aceito", n)
		}
	}
	deep := bytes.Repeat([]byte{0x81}, 17)
	if _, err := cborDecode(append(deep, 0x01)); err == nil {
		t.Fatal("aninhamento profundo aceito")
	}
}

func FuzzAppAttestNeverPanics(f *testing.F) {
	f.Add([]byte{0xa3})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = cborDecode(b)
		_, _ = derAll(b)
	})
}
