// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/der"
	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
)

// Inspeção da CRL, perfil do aparelho, emissão e operações.

func findings(fs []pki.Finding) map[string]pki.Severity {
	m := map[string]pki.Severity{}
	for _, f := range fs {
		if _, ok := m[f.Code]; !ok {
			m[f.Code] = f.Severity
		}
	}
	return m
}

func mustTime(t time.Time) []byte {
	b, err := der.Time(t)
	if err != nil {
		panic(err)
	}
	return b
}

// rawCRL monta o que o BuildCRL recusa (IDP, extensão crítica, janela longa, sem nextUpdate).
func rawCRL(ca pkitest.Ca, this time.Time, next *time.Time, exts ...[]byte) []byte {
	alg := der.Seq(der.OID("1.2.840.10045.4.3.2"))
	tbs := [][]byte{der.IntN(1), alg, ca.Certificate.RawSubject, mustTime(this)}
	if next != nil {
		tbs = append(tbs, mustTime(*next))
	}
	all := append([][]byte{der.Seq(der.OID("2.5.29.20"), der.Octets(der.IntN(1)))}, exts...)
	tbs = append(tbs, der.Context(0, true, der.Seq(all...)))
	t := der.Seq(tbs...)
	h := sha256.Sum256(t)
	sig, err := ecdsa.SignASN1(rand.Reader, ca.Key, h[:])
	if err != nil {
		panic(err)
	}
	return der.Seq(t, alg, der.Bits(sig))
}

// idp é o IDP como o step-ca o põe: crítico, com fullName URI.
func idp() []byte {
	uri := der.Context(6, false, []byte("https://ca.example.com/1.0/crl"))
	dp := der.Seq(der.Context(0, true, der.Context(0, true, uri)))
	return der.Seq(der.OID("2.5.29.28"), der.Bool(true), der.Octets(dp))
}

func goodCRL(t *testing.T, ca pkitest.Ca, this time.Time) []byte {
	t.Helper()
	b, err := pki.BuildCRL(ca.Signer(), big.NewInt(10), this, this.Add(day), nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var trusted = []*x509.Certificate{hier.Current.Certificate, hier.Next.Certificate}

func inspect(b []byte, at time.Time) map[string]pki.Severity {
	return findings(pki.InspectCRL(b, trusted, at))
}

func TestCRLFromEitherIntermediatePasses(t *testing.T) { // BK-A21, BK-A28
	if f := inspect(goodCRL(t, hier.Current, now.Add(-600*time.Second)), now); len(f) != 0 {
		t.Error(f)
	}
	if f := inspect(goodCRL(t, hier.Next, now.Add(-600*time.Second)), now); len(f) != 0 {
		t.Error(f)
	}
}

func TestIDPIsAnError(t *testing.T) { // BK-A23, BK-A28, critério 4
	next := now.Add(12 * time.Hour)
	f := inspect(rawCRL(hier.Current, now, &next, idp()), now)
	if f["IDP_PRESENT"] != pki.Error || f["CRITICAL_EXTENSION"] != pki.Error {
		t.Error(f)
	}
}

func TestUnknownIssuerAndBadSignatureAreErrors(t *testing.T) {
	stranger := pkitest.Intermediate(pkitest.NewHierarchy(now, 30*day).Root, "Example Device CA 1", now, 30*day)
	if inspect(goodCRL(t, stranger, now), now)["BAD_SIGNATURE"] != pki.Error {
		t.Error("BAD_SIGNATURE")
	}
	other := pkitest.Intermediate(hier.Root, "Example Other CA", now, 30*day)
	if inspect(goodCRL(t, other, now), now)["UNKNOWN_ISSUER"] != pki.Error {
		t.Error("UNKNOWN_ISSUER")
	}
}

func TestGarbageIsAnError(t *testing.T) {
	if inspect([]byte{0x30, 0x03, 1, 2, 3}, now)["UNPARSEABLE"] != pki.Error {
		t.Error("UNPARSEABLE")
	}
}

func TestExpiredMissingOrTooLongNextUpdateAreErrors(t *testing.T) { // BK-A24, BK-A28
	if inspect(goodCRL(t, hier.Current, now.Add(-25*time.Hour)), now)["EXPIRED"] != pki.Error {
		t.Error("EXPIRED")
	}
	if inspect(rawCRL(hier.Current, now, nil), now)["NO_NEXT_UPDATE"] != pki.Error {
		t.Error("NO_NEXT_UPDATE")
	}
	week := now.Add(7 * day)
	if inspect(rawCRL(hier.Current, now, &week), now)["WINDOW_TOO_LONG"] != pki.Error {
		t.Error("WINDOW_TOO_LONG")
	}
}

func TestLateOrAlmostExpiredPublicationIsAWarning(t *testing.T) { // BK-A24, BK-A28
	late := inspect(goodCRL(t, hier.Current, now.Add(-2*time.Hour)), now)
	if len(late) != 1 || late["STALE"] != pki.Warning {
		t.Error(late)
	}
	almost := inspect(goodCRL(t, hier.Current, now.Add(-(23*60+30)*time.Minute)), now)
	if almost["EXPIRING"] != pki.Warning {
		t.Error(almost)
	}
	if !pki.Passes(pki.InspectCRL(goodCRL(t, hier.Current, now.Add(-2*time.Hour)), trusted, now)) {
		t.Error("aviso não reprova")
	}
}

// ---- DeviceProfile (BK-A12, A13, A16, A17) ----

const devID = "d7Hq2kLmN9pQrS4t"

var (
	profile = pki.DefaultDeviceProfile()
	devKey  = pkitest.EC256()
)

func goodDevice() *pkitest.CertBuilder {
	return pkitest.DeviceCert(hier.Current, &devKey.PublicKey, devID, now.Add(-60*time.Second), now.Add(30*day))
}

func codesOf(c *x509.Certificate) []string {
	return codesFor(c, hier.Current.Certificate)
}

func codesFor(c, issuer *x509.Certificate) []string {
	var out []string
	for _, f := range profile.Check(c, devID, pkitest.SPKI(&devKey.PublicKey), issuer, now) {
		out = append(out, f.Code)
	}
	return out
}

func TestConformingCertificatePasses(t *testing.T) { // BK-A17
	if c := codesOf(goodDevice().Build()); len(c) != 0 {
		t.Error(c)
	}
	if id, ok := profile.DeviceIDOf(goodDevice().Build()); !ok || id != devID {
		t.Error(id)
	}
}

func TestDeviceIDRules(t *testing.T) { // BK-A16
	for id, want := range map[string]bool{devID: true, "0123456789abcdef": true, "0123456789012345": false, "12345678901": false,
		"maria.silva@example.com": false, strings.Repeat("a", 65): false, "abcdefghijklmnop ": false} {
		if pki.IsValidDeviceID(id) != want {
			t.Errorf("%q", id)
		}
	}
	if _, err := profile.DeviceURI("5511999998888"); err == nil {
		t.Error("número de telefone")
	}
	if u, _ := profile.DeviceURI(devID); u != "urn:possessio:device:"+devID {
		t.Error(u)
	}
}

func TestNamespaceMustBeAnAbsoluteURNPrefix(t *testing.T) { // BK-A16
	for _, ns := range []string{"https://example.com/", "urn:example:device"} {
		if _, err := pki.NewDeviceProfile(ns, 30*day, 0.1, nil); err == nil {
			t.Error(ns)
		}
	}
	if _, err := pki.NewDeviceProfile("urn:example:mobile:device:", 30*day, 0.1, nil); err != nil {
		t.Error(err)
	}
}

func has(codes []string, c string) bool { return slices.Contains(codes, c) }

func TestEmailSANIsRefused(t *testing.T) { // BK-A12, BK-A17, critério 7
	for _, b := range []*pkitest.CertBuilder{goodDevice().Email("maria@example.com"), goodDevice().DNS("phone.example.com"),
		goodDevice().ClearSans(), goodDevice().ClearSans().URI("urn:x-other:device:" + devID)} {
		if !has(codesOf(b.Build()), "SAN") {
			t.Error("SAN")
		}
	}
}

func TestPersonalDataInTheSubjectIsRefused(t *testing.T) { // BK-A12
	if !has(codesOf(goodDevice().SubjectAttribute("2.5.4.10", "Maria Silva").Build()), "SUBJECT") ||
		!has(codesOf(goodDevice().CN("Maria Silva").Build()), "SUBJECT") {
		t.Error("SUBJECT")
	}
}

func TestSubjectIsComparedExactly(t *testing.T) { // o CN é comparado com caixa
	if !has(codesOf(goodDevice().CN(strings.ToUpper(devID)).Build()), "SUBJECT") {
		t.Error("CN com outra caixa não é o device_id")
	}
}

func TestExtraEKUOrKeyUsageIsRefused(t *testing.T) { // BK-A17, critério 7
	cases := map[string]*pkitest.CertBuilder{
		"EXTENDED_KEY_USAGE": goodDevice().EKU(pkitest.EKUClientAuth, pkitest.EKUServerAuth),
		"KEY_USAGE":          goodDevice().KeyUsage(true, pkitest.DigitalSignature, pkitest.KeyEncipherment),
	}
	for code, b := range cases {
		if !has(codesOf(b.Build()), code) {
			t.Error(code)
		}
	}
	if !has(codesOf(goodDevice().EKU().Build()), "EXTENDED_KEY_USAGE") || !has(codesOf(goodDevice().KeyUsage(false, 0).Build()), "KEY_USAGE") {
		t.Error("vazio ou não crítico")
	}
}

func TestCACertificateOrMissingBasicConstraintsIsRefused(t *testing.T) {
	if !has(codesOf(goodDevice().CA(0).Build()), "BASIC_CONSTRAINTS") || !has(codesOf(goodDevice().NoBasicConstraints().Build()), "BASIC_CONSTRAINTS") {
		t.Error("BASIC_CONSTRAINTS")
	}
}

func TestUnknownExtensionIsRefusedButStepProvisionerExtensionPasses(t *testing.T) {
	v := der.Seq(der.IntN(1), der.UTF8("possessio-enroll"))
	if !has(codesOf(goodDevice().Extension("1.2.3.4.5", false, der.UTF8("x")).Build()), "UNEXPECTED_EXTENSION") {
		t.Error("desconhecida")
	}
	if c := codesOf(goodDevice().Extension(pki.StepProvisionerExtension, false, v).Build()); len(c) != 0 {
		t.Error(c)
	}
	if !has(codesOf(goodDevice().Extension(pki.StepProvisionerExtension, true, v).Build()), "UNEXPECTED_EXTENSION") {
		t.Error("crítica")
	}
}

func TestKeyOtherThanTheCSRKeyIsRefused(t *testing.T) {
	other := pkitest.DeviceCert(hier.Current, &pkitest.EC256().PublicKey, devID, now, now.Add(30*day)).Build()
	if !has(codesOf(other), "PUBLIC_KEY") {
		t.Error("PUBLIC_KEY")
	}
}

func TestCertificateFromAnotherIntermediateIsRefused(t *testing.T) {
	fromNext := pkitest.DeviceCert(hier.Next, &devKey.PublicKey, devID, now, now.Add(30*day)).Build()
	if !has(codesOf(fromNext), "ISSUER") {
		t.Error("ISSUER")
	}
}

func TestValidityRules(t *testing.T) { // BK-A13, critério 7
	if !has(codesOf(goodDevice().Validity(now, now.Add(34*day)).Build()), "LIFETIME") {
		t.Error("LIFETIME")
	}
	if c := codesOf(goodDevice().Validity(now.Add(-60*time.Second), now.Add(33*day)).Build()); len(c) != 0 {
		t.Error(c)
	}
	if !has(codesOf(goodDevice().Validity(now.Add(-31*day), now.Add(-time.Second)).Build()), "EXPIRED") {
		t.Error("EXPIRED")
	}
	if !has(codesOf(goodDevice().Validity(now.Add(time.Hour), now.Add(20*day)).Build()), "NOT_YET_VALID") {
		t.Error("NOT_YET_VALID")
	}
	short := pkitest.Intermediate(hier.Root, "Short", now, 10*day)
	past := pkitest.DeviceCert(short, &devKey.PublicKey, devID, now, now.Add(20*day)).Build()
	if !has(codesFor(past, short.Certificate), "AFTER_ISSUER") {
		t.Error("AFTER_ISSUER")
	}
}

func TestValidityHasJitterWithinTenPercentAndStopsAtTheIssuer(t *testing.T) { // BK-A13
	r := newDetRand(42)
	minS, maxS := int64(1<<62), int64(0)
	for range 2000 {
		v, err := profile.Validity(now, hier.Current.Certificate, r)
		if err != nil || !v.NotBefore.Equal(now) {
			t.Fatal(err)
		}
		s := int64(v.Length() / time.Second)
		minS, maxS = min(minS, s), max(maxS, s)
	}
	if minS < 27*86400 || minS >= 28*86400 || maxS > 33*86400 || maxS <= 32*86400 {
		t.Errorf("min %d max %d", minS, maxS)
	}
	short := pkitest.Intermediate(hier.Root, "Short", now, 10*day)
	v, err := profile.Validity(now, short.Certificate, r)
	if err != nil || !v.NotAfter.Equal(short.Certificate.NotAfter) {
		t.Error(v, err)
	}
	dying := pkitest.Intermediate(hier.Root, "Dying", now, 30*time.Minute)
	if _, err := profile.Validity(now, dying.Certificate, r); !errors.Is(err, pki.ErrIssuerExpiresTooSoon) {
		t.Error(err)
	}
}

func TestDeviceIDOfRefusesAnythingOutsideTheProfile(t *testing.T) {
	for _, b := range []*pkitest.CertBuilder{goodDevice().Email("x@example.com"), goodDevice().CN("someone-else-0001"),
		goodDevice().ClearSans().URI(pki.DefaultNamespace + "12345")} {
		if id, ok := profile.DeviceIDOf(b.Build()); ok {
			t.Error(id)
		}
	}
}

func TestInvalidDeviceIDFailsBeforeAnythingElse(t *testing.T) {
	f := profile.Check(goodDevice().Build(), "12345678901", pkitest.SPKI(&devKey.PublicKey), hier.Current.Certificate, now)
	if len(f) != 1 || f[0].Code != "DEVICE_ID_INVALID" {
		t.Error(f)
	}
}

// ---- CSR e emissão conferida (IssuanceTest) ----

func clock() time.Time { return now }

func validity(t *testing.T) pki.Validity {
	t.Helper()
	v, err := profile.Validity(now, hier.Current.Certificate, newDetRand(1))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func reason(err error) pki.IssuanceReason {
	var ie *pki.IssuanceError
	if errors.As(err, &ie) {
		return ie.Reason
	}
	return ""
}

func TestCSRIsParsedAndItsSignatureChecked(t *testing.T) {
	k := pkitest.EC256()
	b := pkitest.CSR(k, devID)
	c, err := pki.ParseCSR(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(c.SPKI) != string(pkitest.SPKI(&k.PublicKey)) {
		t.Error("chave")
	}
	if !strings.HasPrefix(c.PEM(), "-----BEGIN CERTIFICATE REQUEST-----\n") {
		t.Error(c.PEM())
	}
	tampered := slices.Clone(b)
	tampered[len(tampered)-5] ^= 1
	if _, err := pki.ParseCSR(tampered); err == nil {
		t.Error("assinatura adulterada")
	}
	if _, err := pki.ParseCSR([]byte{0x30, 0}); err == nil {
		t.Error("vazio")
	}
}

func TestConformingCertificateIsHandedOver(t *testing.T) { // BK-A17
	ca := pkitest.NewInMemoryIssuer(hier.Current, clock, nil)
	c, err := pki.NewCheckedIssuer(ca, profile, clock).Issue(pkitest.CSR(pkitest.EC256(), devID), devID, validity(t))
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := profile.DeviceIDOf(c.Certificate); id != devID || len(ca.Revoked()) != 0 {
		t.Error(id)
	}
}

func TestCertificateOutsideTheProfileIsRevokedAndRefused(t *testing.T) { // BK-A17
	drifting := pkitest.NewInMemoryIssuer(hier.Current, clock, func(b *pkitest.CertBuilder) *pkitest.CertBuilder { return b.Email("maria@example.com") })
	_, err := pki.NewCheckedIssuer(drifting, profile, clock).Issue(pkitest.CSR(pkitest.EC256(), devID), devID, validity(t))
	if reason(err) != pki.ProfileMismatch || !strings.Contains(err.Error(), "SAN") {
		t.Fatal(err)
	}
	if len(drifting.Revoked()) != 1 || drifting.Revoked()[0].Serial.Cmp(drifting.Issued()[0].Certificate.SerialNumber) != 0 {
		t.Error("revogado")
	}
}

func TestFailedRevocationOfABadCertificateIsReported(t *testing.T) {
	drifting := pkitest.NewInMemoryIssuer(hier.Current, clock, func(b *pkitest.CertBuilder) *pkitest.CertBuilder { return b.EKU(pkitest.EKUServerAuth) })
	drifting.FailRevocation(true)
	_, err := pki.NewCheckedIssuer(drifting, profile, clock).Issue(pkitest.CSR(pkitest.EC256(), devID), devID, validity(t))
	var ie *pki.IssuanceError
	if !errors.As(err, &ie) || ie.Reason != pki.ProfileMismatch || ie.Suppressed == nil {
		t.Fatal(err)
	}
}

func TestInvalidRequestsNeverReachTheCA(t *testing.T) {
	ca := pkitest.NewInMemoryIssuer(hier.Current, clock, nil)
	checked := pki.NewCheckedIssuer(ca, profile, clock)
	_, e1 := checked.Issue(pkitest.CSR(pkitest.EC256(), devID), "12345678901", validity(t))
	long, _ := pki.NewValidity(now, now.Add(40*day))
	_, e2 := checked.Issue(pkitest.CSR(pkitest.EC256(), devID), devID, long)
	_, e3 := checked.Issue([]byte{1, 2, 3}, devID, validity(t))
	for _, e := range []error{e1, e2, e3} {
		if reason(e) != pki.InvalidRequest {
			t.Error(e)
		}
	}
	if len(ca.Issued()) != 0 {
		t.Error("chegou à CA")
	}
}

func TestRevokedCertificatesFeedTheCRL(t *testing.T) { // BK-A23, BK-A27
	ca := pkitest.NewInMemoryIssuer(hier.Current, clock, nil)
	c, err := ca.Issue(pkitest.CSR(pkitest.EC256(), devID), devID, validity(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.Revoke(c.Certificate.SerialNumber, pki.KeyCompromise); err != nil {
		t.Fatal(err)
	}
	b, err := pki.BuildCRL(hier.Current.Signer(), big.NewInt(1), now, now.Add(day), ca.Revoked())
	if err != nil {
		t.Fatal(err)
	}
	l := parseCRL(t, b)
	if len(l.RevokedCertificateEntries) != 1 || l.RevokedCertificateEntries[0].SerialNumber.Cmp(c.Certificate.SerialNumber) != 0 {
		t.Error("revogado na CRL")
	}
}

// ---- Sobreposição, inventário e janela (OperationsTest) ----

var life = pki.DefaultDeviceProfile().MaxLifetime()

func ti(ca pkitest.Ca, since time.Time) pki.TrustedIntermediate {
	return pki.TrustedIntermediate{Certificate: ca.Certificate, TrustedSince: since}
}

func overlap(tr []pki.TrustedIntermediate, issuing pkitest.Ca, at time.Time) map[string]pki.Severity {
	return findings(pki.CheckOverlap(tr, issuing.Certificate, life, at))
}

func TestTwoTrustedIntermediatesIssuingFromTheOlderPasses(t *testing.T) { // BK-A21, BK-A29
	longAgo := now.Add(-90 * day)
	if f := overlap([]pki.TrustedIntermediate{ti(hier.Current, longAgo), ti(hier.Next, longAgo)}, hier.Current, now); len(f) != 0 {
		t.Error(f)
	}
}

func TestInitialDeploymentWithBothTrustedTodayPassesExceptTheWaitWarning(t *testing.T) {
	f := overlap([]pki.TrustedIntermediate{ti(hier.Current, now), ti(hier.Next, now)}, hier.Current, now)
	if len(f) != 1 || f["NEXT_TOO_NEW"] != pki.Warning {
		t.Error(f)
	}
}

func TestSingleIntermediateIsAnError(t *testing.T) { // BK-A21, critério 3
	if overlap([]pki.TrustedIntermediate{ti(hier.Current, now.Add(-90*day))}, hier.Current, now)["FEWER_THAN_TWO"] != pki.Error {
		t.Error("uma só")
	}
	if overlap([]pki.TrustedIntermediate{ti(hier.Current, now), ti(hier.Current, now)}, hier.Current, now)["FEWER_THAN_TWO"] != pki.Error {
		t.Error("a mesma chave duas vezes não é sobreposição")
	}
}

func TestIssuingFromAnUntrustedIntermediateIsAnError(t *testing.T) {
	other := pkitest.Intermediate(hier.Root, "Other", now, 365*day)
	if overlap([]pki.TrustedIntermediate{ti(hier.Current, now), ti(hier.Next, now)}, other, now)["ISSUING_NOT_TRUSTED"] != pki.Error {
		t.Error("ISSUING_NOT_TRUSTED")
	}
}

func TestSwitchingBeforeOneLifetimeIsAnErrorAndAfterItPasses(t *testing.T) { // BK-A21, BK-A29
	old, published := now.Add(-200*day), now.Add(-10*day)
	tr := []pki.TrustedIntermediate{ti(hier.Current, old), ti(hier.Next, published)}
	if overlap(tr, hier.Next, now)["SWITCHED_EARLY"] != pki.Error || overlap(tr, hier.Current, now)["NEXT_TOO_NEW"] != pki.Warning {
		t.Error("cedo")
	}
	when := pki.SwitchNotBefore(tr[1], life)
	if !when.Equal(published.Add(life)) {
		t.Error(when)
	}
	if f := overlap(tr, hier.Next, when); len(f) != 0 {
		t.Error(f)
	}
}

func TestIssuingIntermediateExpiringWithinALifetimeIsAnError(t *testing.T) {
	dying := pkitest.Intermediate(hier.Root, "Dying", now, 20*day)
	f := overlap([]pki.TrustedIntermediate{ti(dying, now.Add(-90*day)), ti(hier.Next, now.Add(-90*day))}, dying, now)
	if f["ISSUING_EXPIRES_SOON"] != pki.Error || f["PREPARE_NEXT"] != pki.Warning {
		t.Error(f)
	}
}

func TestLeafOrExpiredCertificateInTheTrustStoreIsReported(t *testing.T) {
	leaf := pkitest.Ca{Certificate: pkitest.DeviceCert(hier.Current, &pkitest.EC256().PublicKey, devID, now, now.Add(30*day)).Build()}
	if overlap([]pki.TrustedIntermediate{ti(hier.Current, now), ti(leaf, now)}, hier.Current, now)["NOT_A_CA"] != pki.Error {
		t.Error("NOT_A_CA")
	}
	gone := pkitest.Intermediate(hier.Root, "Gone", now.Add(-400*day), 30*day)
	if overlap([]pki.TrustedIntermediate{ti(hier.Current, now), ti(hier.Next, now), ti(gone, now)}, hier.Current, now)["EXPIRED_TRUSTED"] != pki.Warning {
		t.Error("EXPIRED_TRUSTED")
	}
}

func TestOldIntermediateRetiresOnlyAfterItsLastCertificateExpires(t *testing.T) {
	last := now.Add(5 * day)
	if pki.CanRetire(last, now) || !pki.CanRetire(last, last) {
		t.Error("retire")
	}
}

func TestInventoryRaisesTheClosestThresholdAndOwnerlessItems(t *testing.T) { // BK-A42, BK-A43, critério 6
	inv := pki.Inventory{Items: []pki.Item{
		{ID: "edge-pin-a", Kind: "edge-pin", Owner: "edge-team", NotAfter: now.Add(30 * day)},
		{ID: "root", Kind: "root", Owner: "pki-team", NotAfter: now.Add(3000 * day)},
		{ID: "nonce-hmac", Kind: "hmac", Owner: "gate-team", NotAfter: now.Add(59 * day)},
		{ID: "jwks-1", Kind: "jwks", Owner: " ", NotAfter: now.Add(400 * day)},
		{ID: "hop-cert", Kind: "hop", Owner: "ops", NotAfter: now.Add(7 * day)},
		{ID: "old-int", Kind: "intermediate", Owner: "pki-team", NotAfter: now.Add(-time.Second)},
	}}
	want := []pki.Alarm{
		{ItemID: "old-int", Level: pki.Critical, Code: "EXPIRED", DaysLeft: -1},
		{ItemID: "hop-cert", Level: pki.Critical, Code: "EXPIRES_IN_7", DaysLeft: 7},
		{ItemID: "edge-pin-a", Level: pki.WarningLevel, Code: "EXPIRES_IN_30", DaysLeft: 30},
		{ItemID: "jwks-1", Level: pki.WarningLevel, Code: "NO_OWNER", DaysLeft: 400},
		{ItemID: "nonce-hmac", Level: pki.Notice, Code: "EXPIRES_IN_60", DaysLeft: 59},
	}
	if got := inv.Alarms(now); !slices.Equal(got, want) || !slices.Equal(inv.Alarms(now), got) {
		t.Errorf("%v", got)
	}
}

func TestInventoryItemFromACertificate(t *testing.T) {
	i := pki.ItemOf("device-ca-1", "intermediate", "pki-team", hier.Current.Certificate)
	if !i.NotAfter.Equal(hier.Current.Certificate.NotAfter) {
		t.Error(i)
	}
}

func TestRevocationWindowIsReportedAndLimitsEnforced(t *testing.T) { // BK-A40, BK-A44
	ok := pki.RevocationWindow{RegistryCacheTTL: 60 * time.Second, CRLPublishInterval: time.Hour, EdgeRefreshInterval: 30 * time.Minute}
	if ok.Binding() != 60*time.Second || ok.Handshake() != 90*time.Minute || len(ok.Findings()) != 0 {
		t.Error("ok")
	}
	bad := pki.RevocationWindow{RegistryCacheTTL: 5 * time.Minute, CRLPublishInterval: 2 * time.Hour, EdgeRefreshInterval: 6 * time.Hour}
	var codes []string
	for _, f := range bad.Findings() {
		codes = append(codes, f.Code)
	}
	if strings.Join(codes, ",") != "CACHE_TTL,CRL_PUBLISH_INTERVAL,EDGE_REFRESH_INTERVAL" {
		t.Error(codes)
	}
}
