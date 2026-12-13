// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"os"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
	"possessiosec.com/possessio/go/server"
)

// Matrícula de ponta a ponta sobre a CA de teste, com a conferência de perfil (BK-A17), e os vetores de referência
// (testdata/reference-vectors.json).

type pkiRig struct {
	clock    *mutableClock
	h        pkitest.Hierarchy
	ca       *pkitest.InMemoryIssuer
	registry *InMemoryDeviceRegistry
	audit    *InMemoryAuditLog
}

func newPKIRig() *pkiRig {
	c := &mutableClock{now: t0}
	h := pkitest.NewHierarchy(t0, 400*24*time.Hour)
	return &pkiRig{c, h, pkitest.NewInMemoryIssuer(h.Current, c.Now, nil), NewInMemoryDeviceRegistry(), &InMemoryAuditLog{}}
}

func (r *pkiRig) service(t *testing.T, delegate pki.DeviceCertificateIssuer, ca pkitest.Ca) *EnrollmentService {
	t.Helper()
	issuer := NewPkiCertificateIssuer(pki.NewCheckedIssuer(delegate, pki.DefaultDeviceProfile(), r.clock.Now),
		func() *x509.Certificate { return ca.Certificate })
	s, err := NewEnrollmentService(Deps{Config: DefaultEnrollmentConfig(), Clock: r.clock.Now, Challenges: NewInMemoryChallengeStore(),
		Attestation: &fakeAttestation{}, Issuer: issuer, Registry: r.registry, Audit: r.audit})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIssuesARealCertificateInTheDeviceProfile(t *testing.T) {
	r := newPKIRig()
	k := p256()
	res := enrollNew(t, r.service(t, r.ca, r.h.Current), caller("u1", "J1"), k)
	cert, err := x509.ParseCertificate(res.Certificate.DER)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := pki.DefaultDeviceProfile().DeviceIDOf(cert); !ok || id != res.DeviceID {
		t.Error(id)
	}
	if !k.PublicKey.Equal(cert.PublicKey) || cert.SerialNumber.Text(16) != res.Certificate.Serial ||
		server.X5tS256(cert.Raw) != res.Certificate.X5tS256() || !cert.NotAfter.Equal(res.Certificate.NotAfter) || len(res.Certificate.Chain) != 1 {
		t.Error("certificado")
	}
	d, _ := r.registry.ByID(res.DeviceID)
	if d.X5tS256 != res.Certificate.X5tS256() {
		t.Error("cadastro")
	}
}

func TestCertificateOutsideTheProfileIsRefusedAndNothingIsWritten(t *testing.T) {
	r := newPKIRig()
	drifting := pkitest.NewInMemoryIssuer(r.h.Current, r.clock.Now, func(b *pkitest.CertBuilder) *pkitest.CertBuilder {
		return b.SubjectAttribute("2.5.4.10", "Example Bank")
	})
	_, err := tryEnroll(r.service(t, drifting, r.h.Current), caller("u1", "J1"), p256())
	expect(t, IssuanceFailed, err)
	if len(r.registry.All()) != 0 || len(drifting.Revoked()) != 1 {
		t.Error("o certificado fora do perfil foi revogado pela PKI e nada foi escrito")
	}
}

func TestRenewalAndRevocationReachTheCAWithTheirReasons(t *testing.T) {
	r := newPKIRig()
	s := r.service(t, r.ca, r.h.Current)
	c := caller("u1", "J1")
	first := enrollNew(t, s, c, p256())
	second, err := s.Renew(c, first.Certificate.X5tS256(), csrOf(p256()))
	if err != nil {
		t.Fatal(err)
	}
	r.clock.advance(10 * time.Minute)
	if s.Sweep() != 1 {
		t.Fatal("varredura")
	}
	if err := s.Revoke("admin", first.DeviceID, "r1"); err != nil {
		t.Fatal(err)
	}
	rev := r.ca.Revoked()
	s1, _ := new(big.Int).SetString(first.Certificate.Serial, 16)
	s2, _ := new(big.Int).SetString(second.Certificate.Serial, 16)
	if len(rev) != 2 || rev[0].Serial.Cmp(s1) != 0 || rev[0].Reason != pki.Superseded || rev[1].Serial.Cmp(s2) != 0 || rev[1].Reason != pki.CessationOfOperation {
		t.Errorf("%+v", rev)
	}
}

func TestMissedAttestationRevokesWithPrivilegeWithdrawn(t *testing.T) {
	r := newPKIRig()
	issuer := NewPkiCertificateIssuer(r.ca, func() *x509.Certificate { return r.h.Current.Certificate })
	if err := issuer.Revoke("0a", AttestationMissing); err != nil {
		t.Fatal(err)
	}
	if rev := r.ca.Revoked(); len(rev) != 1 || rev[0].Reason != pki.PrivilegeWithdrawn || rev[0].Serial.Int64() != 10 {
		t.Errorf("%+v", rev)
	}
	if err := issuer.Revoke("zz", Superseded); err == nil {
		t.Error("série inválida")
	}
}

func TestValidityStopsAtTheIssuingIntermediate(t *testing.T) {
	r := newPKIRig()
	short := pkitest.Intermediate(r.h.Root, "Example Device CA 3", t0, 10*24*time.Hour)
	issuer := NewPkiCertificateIssuer(pki.NewCheckedIssuer(pkitest.NewInMemoryIssuer(short, r.clock.Now, nil), pki.DefaultDeviceProfile(), r.clock.Now),
		func() *x509.Certificate { return short.Certificate })
	if na, _ := issuer.IssuingCANotAfter(); !na.Equal(short.Certificate.NotAfter) {
		t.Error(na)
	}
	res := enrollNew(t, r.service(t, pkitest.NewInMemoryIssuer(short, r.clock.Now, nil), short), caller("u1", "J1"), p256())
	if !res.Certificate.NotAfter.Equal(short.Certificate.NotAfter) {
		t.Error(res.Certificate.NotAfter)
	}
}

// ---- vetores de referência ----

func reference(t *testing.T) (map[string]any, map[string]any) {
	t.Helper()
	b, err := os.ReadFile("testdata/reference-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return f["csrs"].(map[string]any), f["outputs"].(map[string]any)
}

func std(t *testing.T, s any) []byte {
	b, err := base64.StdEncoding.DecodeString(s.(string))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func strMap(v any) map[string]string {
	out := map[string]string{}
	for k, x := range v.(map[string]any) {
		out[k] = x.(string)
	}
	return out
}

func TestOraclePkcs10(t *testing.T) {
	csrs, out := reference(t)
	for name, raw := range out["pkcs10"].(map[string]any) {
		want := raw.(map[string]any)
		got, err := ParsePkcs10(std(t, csrs[name]))
		if (err == nil) != want["ok"].(bool) {
			t.Errorf("%s: obtido %v esperado %v", name, err, want["ok"])
			continue
		}
		if err != nil {
			expect(t, BadCSR, err)
			continue
		}
		cn, _ := want["commonName"].(string)
		if base64.StdEncoding.EncodeToString(got.SPKIDER) != want["spki"] || got.SPKIS256 != want["spkiS256"] || got.CommonName != cn ||
			got.HasCommonName != (want["commonName"] != nil) {
			t.Errorf("%s: campos diferem", name)
		}
	}
}

func TestOracleBindingHash(t *testing.T) {
	csrs, out := reference(t)
	for _, raw := range out["bindingHash"].([]any) {
		c := raw.([]any)
		csr, err := ParsePkcs10(std(t, csrs[c[1].(string)]))
		if err != nil {
			t.Fatal(err)
		}
		if got := base64.StdEncoding.EncodeToString(BindingHash(b64url(c[0].(string)), csr)); got != c[2] {
			t.Errorf("%v: %s", c, got)
		}
	}
}

func TestOracleAuditCanonicalAndChain(t *testing.T) {
	_, out := reference(t)
	for _, raw := range out["canonical"].([]any) {
		c := raw.([]any)
		if got := Canonical(strMap(c[0])); got != c[1] {
			t.Errorf("canonical\n obtido   %s\n esperado %s", got, c[1])
		}
	}
	prev := AuditGenesis
	for _, raw := range out["auditChain"].([]any) {
		c := raw.(map[string]any)
		at, _ := time.Parse(time.RFC3339Nano, c["at"].(string))
		dev, _ := c["deviceId"].(string)
		req, _ := c["requestId"].(string)
		e := AuditEntry{At: at, Actor: c["actor"].(string), Action: c["action"].(string), DeviceID: dev, Before: strMap(c["before"]), After: strMap(c["after"]), RequestID: req}
		if prev != c["prev"] {
			t.Fatal("prev")
		}
		got := AuditHash(prev, e)
		if got != c["hash"] {
			t.Errorf("%s: obtido %s esperado %s", e.Action, got, c["hash"])
		}
		prev = got
	}
}

func TestOracleLifetimeRenewAfterDeviceIDAndPrefixes(t *testing.T) {
	_, out := reference(t)
	for _, raw := range out["lifetime"].([]any) {
		c := raw.([]any)
		got := jitteredLifetime(time.Duration(c[0].(int64))*time.Second, num(c[1]), num(c[2]))
		if int64(got/time.Second) != c[3].(int64) {
			t.Errorf("%v: %v", c, got)
		}
	}
	for _, raw := range out["renewAfter"].([]any) {
		c := raw.([]any)
		nb, _ := time.Parse(time.RFC3339Nano, c[0].(string))
		na, _ := time.Parse(time.RFC3339Nano, c[1].(string))
		want, _ := time.Parse(time.RFC3339Nano, c[2].(string))
		if got := renewAfter(nb, na); !got.Equal(want) {
			t.Errorf("%v: %v", c, got)
		}
	}
	for _, raw := range out["deviceIds"].([]any) {
		c := raw.([]any)
		b, _ := hex.DecodeString(c[0].(string))
		if got := deviceIDFrom(b); got != c[1] {
			t.Errorf("%v: %s", c, got)
		}
	}
	for _, raw := range out["uriPrefixes"].([]any) {
		c := raw.([]any)
		_, err := DefaultEnrollmentConfig().WithDeviceURIPrefix(c[0].(string))
		if (err == nil) != c[1].(bool) {
			t.Errorf("%v", c)
		}
	}
}

func num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int64:
		return float64(x)
	}
	panic("número")
}

func TestOracleCoversEveryCSR(t *testing.T) {
	csrs, out := reference(t)
	p := out["pkcs10"].(map[string]any)
	var missing []string
	for k := range csrs {
		if _, ok := p[k]; !ok {
			missing = append(missing, k)
		}
	}
	if len(missing) != 0 || len(p) < 20 {
		t.Error(missing, len(p))
	}
}
