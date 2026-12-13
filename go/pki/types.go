// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package pki é a PKI de aparelhos da suíte Possessio (S-0025). Não implementa uma CA: o step-ca (padrão) ou o EJBCA emite; este pacote acrescenta o que falta
// a eles para o mTLS de aparelho: a CRL sem Issuing Distribution Point (possessio-crl), o perfil do
// certificado, a sobreposição de intermediárias, o inventário de vencimentos e o cliente do step-ca.
// Só biblioteca padrão, sem cgo. Regras: spec/suite/pki.md (BK-A12..A13, A16, A17, A20..A29, A40..A44).
package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"possessiosec.com/possessio/go/internal/der"
)

// Severity é a gravidade de um achado.
type Severity string

const (
	Error   Severity = "ERROR"
	Warning Severity = "WARNING"
)

// Finding é um achado de checagem (CRL, sobreposição, perfil, janela de revogação).
type Finding struct {
	Severity Severity
	// Code é estável, para o possessio doctor e para alarmes.
	Code string
	// Message explica para quem opera, sem dado pessoal.
	Message string
}

func errorf(code, msg string) Finding { return Finding{Error, code, msg} }
func warnf(code, msg string) Finding  { return Finding{Warning, code, msg} }

// Passes é verdadeiro quando nenhum achado é erro.
func Passes(fs []Finding) bool {
	for _, f := range fs {
		if f.Severity == Error {
			return false
		}
	}
	return true
}

func codes(fs []Finding) string {
	var c []string
	for _, f := range fs {
		c = append(c, f.Code)
	}
	return strings.Join(c, ",")
}

// RevocationReason é o CRLReason do RFC 5280 §5.3.1 usado pela suíte.
type RevocationReason int

const (
	Unspecified          RevocationReason = 0
	KeyCompromise        RevocationReason = 1
	AffiliationChanged   RevocationReason = 3
	Superseded           RevocationReason = 4
	CessationOfOperation RevocationReason = 5
	PrivilegeWithdrawn   RevocationReason = 9
)

var reasonNames = map[RevocationReason]string{
	Unspecified: "UNSPECIFIED", KeyCompromise: "KEY_COMPROMISE", AffiliationChanged: "AFFILIATION_CHANGED",
	Superseded: "SUPERSEDED", CessationOfOperation: "CESSATION_OF_OPERATION", PrivilegeWithdrawn: "PRIVILEGE_WITHDRAWN",
}

// Valid diz se o motivo é um dos aceitos.
func (r RevocationReason) Valid() bool { _, ok := reasonNames[r]; return ok }

func (r RevocationReason) String() string {
	if n, ok := reasonNames[r]; ok {
		return n
	}
	return fmt.Sprintf("RevocationReason(%d)", int(r))
}

// ParseRevocationReason lê o nome do motivo (KEY_COMPROMISE, ...).
func ParseRevocationReason(name string) (RevocationReason, error) {
	for r, n := range reasonNames {
		if n == name {
			return r, nil
		}
	}
	return 0, fmt.Errorf("pki: motivo de revogação desconhecido %q", name)
}

// RevokedEntry é um certificado revogado, como o possessio-enroll o registra.
type RevokedEntry struct {
	Serial    *big.Int
	RevokedAt time.Time
	// Reason Unspecified sai da CRL sem extensão de motivo.
	Reason RevocationReason
	// NotAfter é o fim da validade, quando conhecido; entradas já vencidas saem da CRL (BK-A27).
	NotAfter *time.Time
}

// Validity é a janela de validade de um certificado, em segundos inteiros.
type Validity struct{ NotBefore, NotAfter time.Time }

// ErrInvalidValidity — notAfter não é depois de notBefore.
var ErrInvalidValidity = errors.New("pki: notAfter precisa vir depois de notBefore")

// NewValidity confere que notAfter vem depois de notBefore.
func NewValidity(notBefore, notAfter time.Time) (Validity, error) {
	if !notAfter.After(notBefore) {
		return Validity{}, ErrInvalidValidity
	}
	return Validity{notBefore, notAfter}, nil
}

// Length é a duração da janela.
func (v Validity) Length() time.Duration { return v.NotAfter.Sub(v.NotBefore) }

// IssuedCertificate é o certificado emitido para um aparelho e a cadeia (intermediária primeiro, sem a raiz).
type IssuedCertificate struct {
	Certificate *x509.Certificate
	Chain       []*x509.Certificate
}

// Issuer é a intermediária que emitiu o certificado; nil sem cadeia.
func (c *IssuedCertificate) Issuer() *x509.Certificate {
	if len(c.Chain) == 0 {
		return nil
	}
	return c.Chain[0]
}

// IssuanceReason diz por que a emissão falhou.
type IssuanceReason string

const (
	// CAUnavailable: a CA não respondeu ou respondeu fora do protocolo.
	CAUnavailable IssuanceReason = "CA_UNAVAILABLE"
	// Refused: a CA recusou a requisição.
	Refused IssuanceReason = "REFUSED"
	// ProfileMismatch: a CA emitiu fora do perfil de aparelho; o certificado foi revogado (BK-A17).
	ProfileMismatch IssuanceReason = "PROFILE_MISMATCH"
	// InvalidRequest: a requisição é inválida antes de chegar à CA.
	InvalidRequest IssuanceReason = "INVALID_REQUEST"
)

// IssuanceError é a falha ao emitir ou revogar.
type IssuanceError struct {
	Reason  IssuanceReason
	Message string
	Cause   error
	// Suppressed é a falha da revogação de um certificado fora do perfil.
	Suppressed error
}

func (e *IssuanceError) Error() string {
	s := string(e.Reason) + ": " + e.Message
	if e.Suppressed != nil {
		s += " (revogação: " + e.Suppressed.Error() + ")"
	}
	return s
}

func (e *IssuanceError) Unwrap() error { return e.Cause }

func issuanceErr(r IssuanceReason, msg string, cause error) *IssuanceError {
	return &IssuanceError{Reason: r, Message: msg, Cause: cause}
}

// DeviceCertificateIssuer emite e revoga certificados de aparelho. StepCaIssuer implementa para o step-ca;
// EJBCA ou CA de nuvem ganham adaptadores próprios. Só o possessio-enroll usa esta interface (BK-A20);
// envolva-a em CheckedIssuer para conferir o perfil (BK-A17).
type DeviceCertificateIssuer interface {
	// Issue emite para o CSR PKCS#10 em DER, já conferido pela matrícula.
	Issue(csr []byte, deviceID string, v Validity) (*IssuedCertificate, error)
	// Revoke revoga o certificado com este número de série.
	Revoke(serial *big.Int, reason RevocationReason) error
}

// SignatureAlgorithm é um algoritmo aceito para assinar CRLs e certificados de aparelho (BK-A27).
type SignatureAlgorithm int

const (
	ECDSASHA256 SignatureAlgorithm = iota
	ECDSASHA384
	RSASHA256
)

type algInfo struct {
	name, oid string
	null      bool
	hash      crypto.Hash
	x509      x509.SignatureAlgorithm
}

var algs = map[SignatureAlgorithm]algInfo{
	ECDSASHA256: {"ECDSA_SHA256", "1.2.840.10045.4.3.2", false, crypto.SHA256, x509.ECDSAWithSHA256},
	ECDSASHA384: {"ECDSA_SHA384", "1.2.840.10045.4.3.3", false, crypto.SHA384, x509.ECDSAWithSHA384},
	RSASHA256:   {"RSA_SHA256", "1.2.840.113549.1.1.11", true, crypto.SHA256, x509.SHA256WithRSA},
}

func (a SignatureAlgorithm) String() string { return algs[a].name }

// OID do AlgorithmIdentifier.
func (a SignatureAlgorithm) OID() string { return algs[a].oid }

// ParseSignatureAlgorithm lê o nome (ECDSA_SHA256, ECDSA_SHA384, RSA_SHA256).
func ParseSignatureAlgorithm(name string) (SignatureAlgorithm, error) {
	for a, i := range algs {
		if i.name == name {
			return a, nil
		}
	}
	return 0, fmt.Errorf("pki: algoritmo desconhecido %q", name)
}

// algorithmIdentifier em DER: RSA leva NULL; ECDSA não leva parâmetros (RFC 5758).
func (a SignatureAlgorithm) algorithmIdentifier() []byte {
	i := algs[a]
	if i.null {
		return der.Seq(der.OID(i.oid), der.NullValue())
	}
	return der.Seq(der.OID(i.oid))
}

// CaSigner assina com a chave de uma intermediária sem expô-la. É o único caminho até a chave para o
// possessio-crl (BK-A20, BK-A23).
type CaSigner interface {
	// Certificate é a intermediária dona da chave.
	Certificate() *x509.Certificate
	// Algorithm é o algoritmo escolhido para esta chave.
	Algorithm() SignatureAlgorithm
	// Sign devolve a assinatura de data no formato X.509 (DER para ECDSA).
	Sign(data []byte) ([]byte, error)
}

// CryptoCaSigner é um CaSigner sobre um crypto.Signer. Com a chave num KMS ou HSM atrás de um
// crypto.Signer (API do KMS; sem cgo, não há PKCS#11 em processo), o material da chave nunca passa por
// aqui (BK-A23).
type CryptoCaSigner struct {
	Cert *x509.Certificate
	Key  crypto.Signer
	Alg  SignatureAlgorithm
}

func (s CryptoCaSigner) Certificate() *x509.Certificate { return s.Cert }
func (s CryptoCaSigner) Algorithm() SignatureAlgorithm  { return s.Alg }

// Sign resume data pelo hash do algoritmo e assina.
func (s CryptoCaSigner) Sign(data []byte) ([]byte, error) {
	i, ok := algs[s.Alg]
	if !ok {
		return nil, errors.New("pki: algoritmo de assinatura desconhecido")
	}
	var digest []byte
	switch i.hash {
	case crypto.SHA256:
		h := sha256.Sum256(data)
		digest = h[:]
	default:
		h := sha512.Sum384(data)
		digest = h[:]
	}
	return s.Key.Sign(rand.Reader, digest, i.hash)
}

// EncodePEM é o PEM (RFC 7468) com linhas de 64 caracteres.
func EncodePEM(label string, derBytes []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: derBytes}))
}

// DecodePEMAll devolve o DER de cada bloco com este rótulo, na ordem do texto. Blocos com cabeçalhos
// ou base64 inválido são ignorados.
func DecodePEMAll(text, label string) [][]byte {
	var out [][]byte
	rest := []byte(text)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == label && len(b.Headers) == 0 {
			out = append(out, b.Bytes)
		}
	}
}

// PEMCertificates lê todos os certificados de um texto PEM.
func PEMCertificates(text string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, b := range DecodePEMAll(text, "CERTIFICATE") {
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}
