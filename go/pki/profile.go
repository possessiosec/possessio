// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"possessiosec.com/possessio/go/internal/der"
)

const (
	// DefaultNamespace é o prefixo padrão da URI do SAN.
	DefaultNamespace = "urn:possessio:device:"
	// StepProvisionerExtension é a extensão que o step-ca põe com nome e tipo do provisioner.
	StepProvisionerExtension = "1.3.6.1.4.1.37476.9000.64.1"
	// BackdateTolerance é a tolerância para o notBefore recuado pela CA (o step-ca recua 1 min).
	BackdateTolerance = 5 * time.Minute
	// MinLifetime é a vida mínima de um certificado; abaixo disso a emissora precisa ser trocada (BK-A29).
	MinLifetime = time.Hour

	oidKeyUsage         = "2.5.29.15"
	oidBasicConstraints = "2.5.29.19"
	oidSAN              = "2.5.29.17"
	oidCN               = "2.5.4.3"
)

var (
	deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	allDigits       = regexp.MustCompile(`^[0-9]+$`)
	namespacePat    = regexp.MustCompile(`^urn:[A-Za-z0-9][A-Za-z0-9-]{0,31}:([A-Za-z0-9._~-]+:)*$`)

	profileExtensions = map[string]bool{oidKeyUsage: true, oidBasicConstraints: true, "2.5.29.37": true, oidSAN: true,
		"2.5.29.14": true, "2.5.29.35": true, "2.5.29.31": true, "1.3.6.1.5.5.7.1.1": true}

	// ErrIssuerExpiresTooSoon: a emissora vence em menos de MinLifetime; troque-a (BK-A29).
	ErrIssuerExpiresTooSoon = errors.New("pki: a intermediária emissora vence cedo demais; troque-a (BK-A29)")
	// ErrInvalidDeviceID: device_id fora da BK-A16.
	ErrInvalidDeviceID = errors.New("pki: device_id inválido (BK-A16)")
)

// DeviceProfile é o perfil do certificado de aparelho: só um device_id opaco, só autenticação de cliente,
// vida curta com jitter e nunca além da emissora (BK-A12, BK-A13, BK-A16, BK-A17). Use NewDeviceProfile ou
// DefaultDeviceProfile; o valor zero não é válido.
type DeviceProfile struct {
	namespace string
	lifetime  time.Duration
	jitter    float64
	extra     map[string]bool
}

// NewDeviceProfile valida o perfil. namespace é uma URN absoluta terminada em ':'; jitter vai de 0 a 0,5;
// allowedExtra são OIDs de extensões não críticas que a CA pode acrescentar sem dado pessoal.
func NewDeviceProfile(namespace string, lifetime time.Duration, jitter float64, allowedExtra []string) (DeviceProfile, error) {
	if !namespacePat.MatchString(namespace) || len(namespace) > 64 {
		return DeviceProfile{}, errors.New("pki: namespace precisa ser um prefixo de URN absoluta terminado em ':' (BK-A16)")
	}
	if lifetime < MinLifetime {
		return DeviceProfile{}, errors.New("pki: vida abaixo de 1 h")
	}
	if !(jitter >= 0 && jitter <= 0.5) {
		return DeviceProfile{}, errors.New("pki: jitter precisa estar entre 0 e 0,5")
	}
	extra := map[string]bool{}
	for _, o := range allowedExtra {
		extra[o] = true
	}
	return DeviceProfile{namespace, lifetime, jitter, extra}, nil
}

// DefaultDeviceProfile é urn:possessio:device:, 30 dias, ± 10 %, com a extensão de provisioner do step-ca.
func DefaultDeviceProfile() DeviceProfile {
	p, err := NewDeviceProfile(DefaultNamespace, 30*24*time.Hour, 0.1, []string{StepProvisionerExtension})
	if err != nil {
		panic(err)
	}
	return p
}

// Namespace é o prefixo da URI do SAN.
func (p DeviceProfile) Namespace() string { return p.namespace }

// Lifetime é a vida padrão do certificado.
func (p DeviceProfile) Lifetime() time.Duration { return p.lifetime }

// MaxLifetime é a vida máxima aceita: lifetime × (1 + jitter), arredondada para cima em segundos.
func (p DeviceProfile) MaxLifetime() time.Duration {
	s := float64(int64(p.lifetime/time.Second)) * (1 + p.jitter)
	return time.Duration(int64(math.Ceil(s))) * time.Second
}

// IsValidDeviceID diz se o device_id segue a BK-A16: 16 a 64 de [A-Za-z0-9_-], nunca só dígitos.
func IsValidDeviceID(id string) bool {
	return deviceIDPattern.MatchString(id) && !allDigits.MatchString(id)
}

// DeviceURI é a URI do SAN para este aparelho.
func (p DeviceProfile) DeviceURI(deviceID string) (string, error) {
	if !IsValidDeviceID(deviceID) {
		return "", ErrInvalidDeviceID
	}
	return p.namespace + deviceID, nil
}

// Float64er é o gerador da variação; *math/rand/v2.Rand serve.
type Float64er interface{ Float64() float64 }

// Validity é a janela de um certificado novo: now até now + lifetime ± jitter, cortada no fim da
// emissora (BK-A13). Falha com ErrIssuerExpiresTooSoon se sobrar menos de MinLifetime.
func (p DeviceProfile) Validity(now time.Time, issuer *x509.Certificate, r Float64er) (Validity, error) {
	start := now.UTC().Truncate(time.Second)
	factor := 1 + (r.Float64()*2-1)*p.jitter
	secs := int64(math.Floor(float64(int64(p.lifetime/time.Second)) * factor))
	end := start.Add(time.Duration(secs) * time.Second)
	if end.After(issuer.NotAfter) {
		end = issuer.NotAfter.UTC()
	}
	if end.Sub(start) < MinLifetime {
		return Validity{}, ErrIssuerExpiresTooSoon
	}
	return Validity{start, end}, nil
}

// sanURIs lê a extensão subjectAltName crua: a lista de GeneralName. ok falso sem extensão ou malformada.
func sanNames(c *x509.Certificate) ([]der.Element, bool) {
	for _, e := range c.Extensions {
		if e.Id.String() == oidSAN {
			seq, err := der.Read(e.Value)
			if err != nil || seq.Tag != der.Sequence {
				return nil, false
			}
			names, err := seq.Children()
			return names, err == nil
		}
	}
	return nil, false
}

// onlyURI devolve a única URI do SAN; falso se há outro nome, nenhum ou mais de um.
func onlyURI(c *x509.Certificate) (string, bool) {
	names, ok := sanNames(c)
	if !ok || len(names) != 1 || names[0].Tag != 0x86 {
		return "", false
	}
	return string(names[0].Content), true
}

// subjectIsCN diz se o subject é exatamente um RDN com um CN igual a id, em UTF8String ou PrintableString
// (o Go do step-ca usa PrintableString quando dá). Comparação exata, com caixa.
func subjectIsCN(raw []byte, id string) bool {
	name, err := der.Read(raw)
	if err != nil || name.Tag != der.Sequence {
		return false
	}
	rdns, err := name.Children()
	if err != nil || len(rdns) != 1 || rdns[0].Tag != der.Set {
		return false
	}
	atvs, err := rdns[0].Children()
	if err != nil || len(atvs) != 1 || atvs[0].Tag != der.Sequence {
		return false
	}
	pair, err := atvs[0].Children()
	if err != nil || len(pair) != 2 {
		return false
	}
	oid, err := pair[0].OID()
	if err != nil || oid != oidCN {
		return false
	}
	return (pair[1].Tag == der.UTF8String || pair[1].Tag == der.PrintableString) && string(pair[1].Content) == id
}

// DeviceIDOf é o device_id de um certificado que segue o perfil: a única SAN é a URI deste namespace e o
// subject é CN=<device_id>.
func (p DeviceProfile) DeviceIDOf(c *x509.Certificate) (string, bool) {
	uri, ok := onlyURI(c)
	if !ok || !strings.HasPrefix(uri, p.namespace) {
		return "", false
	}
	id := uri[len(p.namespace):]
	if !IsValidDeviceID(id) || !subjectIsCN(c.RawSubject, id) {
		return "", false
	}
	return id, true
}

// keyUsageOnlyDigitalSignature confere o BIT STRING do keyUsage: digitalSignature e nenhum outro bit.
func keyUsageOnlyDigitalSignature(value []byte) bool {
	e, err := der.Read(value)
	if err != nil || e.Tag != der.BitString || len(e.Content) < 2 || e.Content[0] > 7 {
		return false
	}
	bits := e.Content[1:]
	if bits[0]&0x80 == 0 || bits[0]&0x7f != 0 {
		return false
	}
	for _, b := range bits[1:] {
		if b != 0 {
			return false
		}
	}
	return true
}

// Check confere um certificado devolvido pela CA contra o perfil (BK-A17). Lista vazia = conforme.
// csrSPKI é o SubjectPublicKeyInfo DER do CSR que o aparelho enviou.
func (p DeviceProfile) Check(c *x509.Certificate, deviceID string, csrSPKI []byte, issuer *x509.Certificate, now time.Time) []Finding {
	out := []Finding{}
	if !IsValidDeviceID(deviceID) {
		return append(out, errorf("DEVICE_ID_INVALID", "device_id fora da BK-A16"))
	}
	if !subjectIsCN(c.RawSubject, deviceID) {
		out = append(out, errorf("SUBJECT", "o subject precisa ser exatamente CN=<device_id>"))
	}
	if uri, ok := onlyURI(c); !ok || uri != p.namespace+deviceID {
		out = append(out, errorf("SAN", "a única SAN precisa ser a URI "+p.namespace+"<device_id>"))
	}
	bcPresent, kuOK := false, false
	for _, e := range c.Extensions {
		switch e.Id.String() {
		case oidBasicConstraints:
			bcPresent = true
		case oidKeyUsage:
			kuOK = e.Critical && keyUsageOnlyDigitalSignature(e.Value)
		}
	}
	if !bcPresent || !c.BasicConstraintsValid || c.IsCA {
		out = append(out, errorf("BASIC_CONSTRAINTS", "basicConstraints precisa estar presente com CA falso"))
	}
	if !kuOK {
		out = append(out, errorf("KEY_USAGE", "keyUsage precisa ser crítico e só digitalSignature"))
	}
	if len(c.ExtKeyUsage) != 1 || len(c.UnknownExtKeyUsage) != 0 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		out = append(out, errorf("EXTENDED_KEY_USAGE", "extendedKeyUsage precisa ser só clientAuth"))
	}
	for _, e := range c.Extensions {
		oid := e.Id.String()
		if !profileExtensions[oid] && (e.Critical || !p.extra[oid]) {
			out = append(out, errorf("UNEXPECTED_EXTENSION", "a extensão "+oid+" não faz parte do perfil de aparelho"))
		}
	}
	if !bytes.Equal(c.RawSubjectPublicKeyInfo, csrSPKI) {
		out = append(out, errorf("PUBLIC_KEY", "a chave do certificado não é a do CSR"))
	}
	if !bytes.Equal(c.RawIssuer, issuer.RawSubject) {
		out = append(out, errorf("ISSUER", "certificado não emitido pela intermediária informada"))
	} else if issuer.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		out = append(out, errorf("SIGNATURE", "a assinatura do certificado não confere com a intermediária"))
	}
	nb, na := c.NotBefore, c.NotAfter
	if nb.After(now.Add(BackdateTolerance)) {
		out = append(out, errorf("NOT_YET_VALID", "notBefore no futuro"))
	}
	if !na.After(now) {
		out = append(out, errorf("EXPIRED", "certificado já vencido"))
	}
	if na.Sub(nb) > p.MaxLifetime()+BackdateTolerance {
		out = append(out, errorf("LIFETIME", fmt.Sprintf("validade maior que %d dias (BK-A13)", int64(p.MaxLifetime()/(24*time.Hour)))))
	}
	if na.After(issuer.NotAfter) {
		out = append(out, errorf("AFTER_ISSUER", "o certificado termina depois da intermediária (BK-A13)"))
	}
	return out
}
