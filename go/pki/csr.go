// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"math/big"
	"time"

	"possessiosec.com/possessio/go/internal/der"
)

// ErrBadCSR é qualquer CSR recusado: malformado, algoritmo não aceito ou assinatura inválida.
var ErrBadCSR = errors.New("pki: CSR inválido")

// Csr é um CSR PKCS#10 (RFC 2986) lido e com a assinatura conferida: prova que quem pede tem a chave
// privada. Só a chave pública sai do aparelho.
type Csr struct {
	DER []byte
	// Subject é o nome pedido em DER (o perfil o ignora e usa CN=<device_id>).
	Subject []byte
	// SPKI é o SubjectPublicKeyInfo DER.
	SPKI      []byte
	PublicKey crypto.PublicKey
}

// ParseCSR lê o CSR e confere a assinatura pela própria chave (EC ou RSA). Lê DER estrito.
func ParseCSR(b []byte) (*Csr, error) {
	top, err := der.Read(b)
	if err != nil {
		return nil, ErrBadCSR
	}
	parts, err := top.Children()
	if err != nil || len(parts) != 3 {
		return nil, ErrBadCSR
	}
	info := parts[0]
	fields, err := info.Children()
	if err != nil || len(fields) < 3 || fields[0].Tag != der.Integer || len(fields[0].Content) != 1 || fields[0].Content[0] != 0 {
		return nil, ErrBadCSR
	}
	subject, spki := fields[1], fields[2]
	if subject.Tag != der.Sequence {
		return nil, ErrBadCSR
	}
	key, err := x509.ParsePKIXPublicKey(spki.Encoded)
	if err != nil {
		return nil, ErrBadCSR
	}
	switch key.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
	default:
		return nil, ErrBadCSR
	}
	algSeq, err := parts[1].Children()
	if err != nil || len(algSeq) == 0 {
		return nil, ErrBadCSR
	}
	oid, err := algSeq[0].OID()
	if err != nil {
		return nil, ErrBadCSR
	}
	var alg SignatureAlgorithm = -1
	for a, i := range algs {
		if i.oid == oid {
			alg = a
		}
	}
	if alg < 0 {
		return nil, ErrBadCSR
	}
	sig, err := parts[2].BitStringBytes()
	if err != nil || !verify(key, alg, info.Encoded, sig) {
		return nil, ErrBadCSR
	}
	return &Csr{DER: append([]byte(nil), b...), Subject: subject.Encoded, SPKI: spki.Encoded, PublicKey: key}, nil
}

func verify(key crypto.PublicKey, alg SignatureAlgorithm, data, sig []byte) bool {
	i := algs[alg]
	var digest []byte
	if i.hash == crypto.SHA256 {
		h := sha256.Sum256(data)
		digest = h[:]
	} else {
		h := sha512.Sum384(data)
		digest = h[:]
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return !i.null && ecdsa.VerifyASN1(k, digest, sig)
	case *rsa.PublicKey:
		return i.null && rsa.VerifyPKCS1v15(k, i.hash, digest, sig) == nil
	}
	return false
}

// PEM é o CSR em PEM, como o step-ca o pede.
func (c *Csr) PEM() string { return EncodePEM("CERTIFICATE REQUEST", c.DER) }

// CheckedIssuer envolve um DeviceCertificateIssuer e confere cada certificado contra o DeviceProfile antes
// de entregá-lo. Fora do perfil, o certificado é revogado e a emissão falha com ProfileMismatch (BK-A17).
type CheckedIssuer struct {
	delegate DeviceCertificateIssuer
	profile  DeviceProfile
	clock    func() time.Time
}

// NewCheckedIssuer envolve delegate.
func NewCheckedIssuer(delegate DeviceCertificateIssuer, profile DeviceProfile, clock func() time.Time) *CheckedIssuer {
	return &CheckedIssuer{delegate, profile, clock}
}

// Issue implementa DeviceCertificateIssuer.
func (c *CheckedIssuer) Issue(csr []byte, deviceID string, v Validity) (*IssuedCertificate, error) {
	if !IsValidDeviceID(deviceID) {
		return nil, issuanceErr(InvalidRequest, "device_id inválido (BK-A16)", nil)
	}
	if v.Length() > c.profile.MaxLifetime() {
		return nil, issuanceErr(InvalidRequest, "validade acima do perfil (BK-A13)", nil)
	}
	parsed, err := ParseCSR(csr)
	if err != nil {
		return nil, issuanceErr(InvalidRequest, "CSR inválido", err)
	}
	issued, err := c.delegate.Issue(csr, deviceID, v)
	if err != nil {
		return nil, err
	}
	if issued == nil || issued.Certificate == nil {
		return nil, issuanceErr(CAUnavailable, "a CA não devolveu certificado", nil)
	}
	var fs []Finding
	if issued.Issuer() == nil {
		fs = []Finding{errorf("ISSUER", "a CA não devolveu o emissor")}
	} else {
		fs = c.profile.Check(issued.Certificate, deviceID, parsed.SPKI, issued.Issuer(), c.clock())
	}
	if Passes(fs) {
		return issued, nil
	}
	serial := new(big.Int).Set(issued.Certificate.SerialNumber)
	if rerr := c.delegate.Revoke(serial, CessationOfOperation); rerr != nil {
		return nil, &IssuanceError{Reason: ProfileMismatch, Suppressed: rerr,
			Message: "certificado fora do perfil de aparelho e a revogação falhou: série " + serial.String() + " " + codes(fs)}
	}
	return nil, issuanceErr(ProfileMismatch, "certificado fora do perfil de aparelho, revogado: "+codes(fs), nil)
}

// Revoke repassa ao emissor.
func (c *CheckedIssuer) Revoke(serial *big.Int, reason RevocationReason) error {
	return c.delegate.Revoke(serial, reason)
}
