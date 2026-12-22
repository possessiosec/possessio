// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package labca é uma CA de aparelhos local: assina com uma chave em memória ou em arquivo, guarda as revogações em
// memória e não publica CRL. Existe para o laboratório rodar sem step-ca e, com Load, para o modo
// POSSESSIO_ENROLL_CA=file do possessio-enroll (compose.devices.yaml, compose-enroll fase A), em que a chave fica num
// segredo do host e a revogação que vale é o estado do aparelho no cadastro, conferido pelo gate a cada chamada. O
// emissor de produção com CRL é o pki.StepCaIssuer (fase B); qualquer um deles roda dentro do pki.CheckedIssuer.
package labca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"possessiosec.com/possessio/go/pki"
)

// Issuer implementa pki.DeviceCertificateIssuer.
type Issuer struct {
	ca      *x509.Certificate
	key     crypto.Signer
	profile pki.DeviceProfile

	mu      sync.Mutex
	revoked map[string]pki.RevocationReason
}

// New monta o emissor sobre uma CA já existente.
func New(ca *x509.Certificate, key crypto.Signer, profile pki.DeviceProfile) (*Issuer, error) {
	if ca == nil || key == nil || !ca.IsCA {
		return nil, errors.New("labca: CA e chave são obrigatórias")
	}
	// Par trocado (chave restaurada de outra cópia): emitiria certificados que a CA publicada não confirma.
	if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(ca.PublicKey) {
		return nil, errors.New("labca: a chave não é a do certificado da CA")
	}
	return &Issuer{ca: ca, key: key, profile: profile, revoked: map[string]pki.RevocationReason{}}, nil
}

// Generate cria uma CA de laboratório nova (P-256, autoassinada) válida de now até now + life.
func Generate(now time.Time, life time.Duration, profile pki.DeviceProfile) (*Issuer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski := sha256.Sum256(elliptic.MarshalCompressed(elliptic.P256(), key.X, key.Y))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Possessio LAB device CA (not for production)"},
		NotBefore: now.Add(-time.Minute).UTC().Truncate(time.Second), NotAfter: now.Add(life).UTC().Truncate(time.Second),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature, SubjectKeyId: ski[:20]}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return New(ca, key, profile)
}

// Load lê a CA e a chave (PEM, EC) de arquivos.
func Load(certPath, keyPath string, profile pki.DeviceProfile) (*Issuer, error) {
	cb, err := os.ReadFile(filepath.Clean(certPath)) // caminho da configuração do operador
	if err != nil {
		return nil, err
	}
	kb, err := os.ReadFile(filepath.Clean(keyPath)) // caminho da configuração do operador
	if err != nil {
		return nil, err
	}
	cp, _ := pem.Decode(cb)
	kp, _ := pem.Decode(kb)
	if cp == nil || kp == nil {
		return nil, errors.New("labca: PEM ilegível")
	}
	ca, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		return nil, err
	}
	var key crypto.Signer
	if k, err := x509.ParseECPrivateKey(kp.Bytes); err == nil {
		key = k
	} else if k8, err := x509.ParsePKCS8PrivateKey(kp.Bytes); err == nil {
		s, ok := k8.(crypto.Signer)
		if !ok {
			return nil, errors.New("labca: chave sem assinatura")
		}
		key = s
	} else {
		return nil, errors.New("labca: chave ilegível")
	}
	return New(ca, key, profile)
}

// CA é o certificado da CA de laboratório.
func (i *Issuer) CA() *x509.Certificate { return i.ca }

// CAPEM é o certificado da CA em PEM, para a borda e o gate confiarem nele no laboratório.
func (i *Issuer) CAPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.ca.Raw})
}

func randomSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 0x7f
	b[0] |= 0x40
	return new(big.Int).SetBytes(b), nil
}

// Issue emite no perfil de aparelho: CN=device_id, uma URI no SAN, só assinatura digital, só autenticação de cliente.
func (i *Issuer) Issue(csr []byte, deviceID string, v pki.Validity) (*pki.IssuedCertificate, error) {
	req, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return nil, err
	}
	if err := req.CheckSignature(); err != nil {
		return nil, err
	}
	uri, err := i.profile.DeviceURI(deviceID)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(uri)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski := sha256.Sum256(req.RawSubjectPublicKeyInfo)
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: deviceID},
		NotBefore: v.NotBefore.UTC(), NotAfter: v.NotAfter.UTC(), BasicConstraintsValid: true, IsCA: false,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{u}, SubjectKeyId: ski[:20], AuthorityKeyId: i.ca.SubjectKeyId}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, i.ca, req.PublicKey, i.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &pki.IssuedCertificate{Certificate: cert, Chain: []*x509.Certificate{i.ca}}, nil
}

// Revoke guarda a revogação em memória; idempotente.
func (i *Issuer) Revoke(serial *big.Int, reason pki.RevocationReason) error {
	if serial == nil || serial.Sign() <= 0 {
		return errors.New("labca: série inválida")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.revoked[serial.Text(16)] = reason
	return nil
}

// Revoked diz se a série foi revogada.
func (i *Issuer) Revoked(serial *big.Int) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	_, ok := i.revoked[serial.Text(16)]
	return ok
}
