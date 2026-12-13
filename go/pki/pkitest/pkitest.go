// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package pkitest é a PKI de teste: raiz, duas intermediárias de aparelho em sobreposição, certificados de
// aparelho com qualquer extensão (inclusive as erradas) e CSR. Só para testes; nunca em produção.
package pkitest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	// SHA-1 só no identificador de chave do RFC 5280 §4.2.1.2, método 1, como o crl.go; não é assinatura.
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"possessiosec.com/possessio/go/internal/der"
	"possessiosec.com/possessio/go/pki"
)

// OIDs e bits de keyUsage usados nos testes.
const (
	KU            = "2.5.29.15"
	EKUClientAuth = "1.3.6.1.5.5.7.3.2"
	EKUServerAuth = "1.3.6.1.5.5.7.3.1"

	DigitalSignature = 0
	KeyEncipherment  = 2
	KeyCertSign      = 5
	CRLSign          = 6
)

var serials atomic.Int64

func init() { serials.Store(0x1000) }

// Ca é uma CA de teste: certificado e chave.
type Ca struct {
	Certificate *x509.Certificate
	Key         *ecdsa.PrivateKey
}

// Signer é o assinador de CRL desta CA, com ECDSA SHA-256.
func (c Ca) Signer() pki.CaSigner {
	return pki.CryptoCaSigner{Cert: c.Certificate, Key: c.Key, Alg: pki.ECDSASHA256}
}

// Hierarchy é a raiz e duas intermediárias de aparelho (atual e próxima).
type Hierarchy struct{ Root, Current, Next Ca }

// EC256 gera uma chave P-256.
func EC256() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// NextSerial é um número de série positivo e único: contador nos bits altos, 63 bits aleatórios.
func NextSerial() *big.Int {
	r, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		panic(err)
	}
	return new(big.Int).Add(new(big.Int).Lsh(big.NewInt(serials.Add(1)), 64), r)
}

// NewHierarchy é a raiz e duas intermediárias válidas por life a partir de now.
func NewHierarchy(now time.Time, life time.Duration) Hierarchy {
	rk := EC256()
	root := Cert().CN("Example Device Root").Key(&rk.PublicKey).SelfSigned(rk).
		Validity(now.Add(-24*time.Hour), now.Add(3650*24*time.Hour)).CA(1).
		KeyUsage(true, KeyCertSign, CRLSign).Build()
	r := Ca{root, rk}
	return Hierarchy{r, Intermediate(r, "Example Device CA 1", now, life),
		Intermediate(r, "Example Device CA 2", now, life+365*24*time.Hour)}
}

// Intermediate é uma intermediária de aparelho com digitalSignature, keyCertSign e cRLSign.
func Intermediate(root Ca, cn string, now time.Time, life time.Duration) Ca {
	k := EC256()
	c := Cert().CN(cn).Key(&k.PublicKey).Issuer(root).Validity(now.Add(-24*time.Hour), now.Add(life)).CA(0).
		KeyUsage(true, DigitalSignature, KeyCertSign, CRLSign).Build()
	return Ca{c, k}
}

// DeviceCert é um certificado de aparelho conforme o perfil padrão, emitido por issuer.
func DeviceCert(issuer Ca, key crypto.PublicKey, deviceID string, notBefore, notAfter time.Time) *CertBuilder {
	return Cert().CN(deviceID).Key(key).Issuer(issuer).Validity(notBefore, notAfter).EndEntity().
		KeyUsage(true, DigitalSignature).EKU(EKUClientAuth).URI(pki.DefaultNamespace + deviceID)
}

// SPKI é o SubjectPublicKeyInfo DER da chave.
func SPKI(key crypto.PublicKey) []byte {
	b, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		panic(err)
	}
	return b
}

// CSR é um CSR PKCS#10 em DER com subject CN=cn (vazio quando cn == ""), assinado pela própria chave.
func CSR(key *ecdsa.PrivateKey, cn string) []byte {
	info := der.Seq(der.IntN(0), name(cn, nil), SPKI(&key.PublicKey), der.Context(0, true, nil))
	h := sha256.Sum256(info)
	sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
	if err != nil {
		panic(err)
	}
	return der.Seq(info, der.Seq(der.OID("1.2.840.10045.4.3.2")), der.Bits(sig))
}

func name(cn string, extra [][2]string) []byte {
	var rdns [][]byte
	for _, e := range extra {
		rdns = append(rdns, der.SetOf(der.Seq(der.OID(e[0]), der.UTF8(e[1]))))
	}
	rdns = append(rdns, der.SetOf(der.Seq(der.OID("2.5.4.3"), der.UTF8(cn))))
	return der.Seq(rdns...)
}

// KeyID é o SHA-1 do BIT STRING da chave pública (RFC 5280 §4.2.1.2, método 1).
func KeyID(key crypto.PublicKey) []byte {
	spki, err := der.Read(SPKI(key))
	if err != nil {
		panic(err)
	}
	parts, err := spki.Children()
	if err != nil || len(parts) != 2 {
		panic("SPKI")
	}
	bits, err := parts[1].BitStringBytes()
	if err != nil {
		panic(err)
	}
	h := sha1.Sum(bits) // identificador de chave, método 1 do RFC 5280
	return h[:]
}

// CertBuilder monta certificados de teste com qualquer combinação de extensões.
type CertBuilder struct {
	cn               string
	subjectExtra     [][2]string
	key              crypto.PublicKey
	issuerCert       *x509.Certificate
	issuerKey        *ecdsa.PrivateKey
	serial           *big.Int
	notBefore        time.Time
	notAfter         time.Time
	pathLen          int
	ca               bool
	basicConstraints bool
	keyUsage         []int
	kuCritical       bool
	eku              []string
	sans             [][]byte
	extra            [][]byte
	keyIDs           bool
}

// Cert começa um certificado vazio com validade de 30 dias.
func Cert() *CertBuilder {
	nb := time.Now().Add(-time.Minute).Truncate(time.Second)
	return &CertBuilder{cn: "test", serial: NextSerial(), notBefore: nb, notAfter: nb.Add(30 * 24 * time.Hour), keyIDs: true, pathLen: -1}
}

func (b *CertBuilder) CN(cn string) *CertBuilder { b.cn = cn; return b }
func (b *CertBuilder) SubjectAttribute(oid, value string) *CertBuilder {
	b.subjectExtra = append(b.subjectExtra, [2]string{oid, value})
	return b
}
func (b *CertBuilder) Key(k crypto.PublicKey) *CertBuilder { b.key = k; return b }
func (b *CertBuilder) Issuer(c Ca) *CertBuilder {
	b.issuerCert, b.issuerKey = c.Certificate, c.Key
	return b
}
func (b *CertBuilder) SelfSigned(k *ecdsa.PrivateKey) *CertBuilder {
	b.issuerCert, b.issuerKey = nil, k
	return b
}
func (b *CertBuilder) Serial(s *big.Int) *CertBuilder { b.serial = s; return b }
func (b *CertBuilder) Validity(nb, na time.Time) *CertBuilder {
	b.notBefore, b.notAfter = nb.Truncate(time.Second), na.Truncate(time.Second)
	return b
}
func (b *CertBuilder) CA(pathLen int) *CertBuilder {
	b.basicConstraints, b.ca, b.pathLen = true, true, pathLen
	return b
}
func (b *CertBuilder) EndEntity() *CertBuilder {
	b.basicConstraints, b.ca, b.pathLen = true, false, -1
	return b
}
func (b *CertBuilder) NoBasicConstraints() *CertBuilder { b.basicConstraints = false; return b }
func (b *CertBuilder) KeyUsage(critical bool, bits ...int) *CertBuilder {
	b.keyUsage, b.kuCritical = bits, critical
	return b
}
func (b *CertBuilder) EKU(oids ...string) *CertBuilder { b.eku = oids; return b }
func (b *CertBuilder) ClearSans() *CertBuilder         { b.sans = nil; return b }
func (b *CertBuilder) URI(u string) *CertBuilder {
	b.sans = append(b.sans, der.Context(6, false, []byte(u)))
	return b
}
func (b *CertBuilder) Email(e string) *CertBuilder {
	b.sans = append(b.sans, der.Context(1, false, []byte(e)))
	return b
}
func (b *CertBuilder) DNS(d string) *CertBuilder {
	b.sans = append(b.sans, der.Context(2, false, []byte(d)))
	return b
}
func (b *CertBuilder) Extension(oid string, critical bool, value []byte) *CertBuilder {
	b.extra = append(b.extra, ext(oid, critical, value))
	return b
}
func (b *CertBuilder) NoKeyIdentifiers() *CertBuilder { b.keyIDs = false; return b }

func ext(oid string, critical bool, value []byte) []byte {
	if critical {
		return der.Seq(der.OID(oid), der.Bool(true), der.Octets(value))
	}
	return der.Seq(der.OID(oid), der.Octets(value))
}

func keyUsageBits(bits []int) []byte {
	mx := 0
	for _, b := range bits {
		mx = max(mx, b)
	}
	v := make([]byte, mx/8+1)
	for _, b := range bits {
		v[b/8] |= 0x80 >> (b % 8)
	}
	return der.TLV(der.BitString, []byte{byte(7 - mx%8)}, v)
}

func mustTime(t time.Time) []byte {
	b, err := der.Time(t)
	if err != nil {
		panic(err)
	}
	return b
}

// Build assina e devolve o certificado já lido pelo crypto/x509.
func (b *CertBuilder) Build() *x509.Certificate {
	var exts [][]byte
	if b.basicConstraints {
		var bc []byte
		switch {
		case b.ca && b.pathLen < 0:
			bc = der.Seq(der.Bool(true))
		case b.ca:
			bc = der.Seq(der.Bool(true), der.IntN(int64(b.pathLen)))
		default:
			bc = der.Seq()
		}
		exts = append(exts, ext("2.5.29.19", true, bc))
	}
	if b.keyUsage != nil {
		exts = append(exts, ext(KU, b.kuCritical, keyUsageBits(b.keyUsage)))
	}
	if len(b.eku) > 0 {
		var oids [][]byte
		for _, o := range b.eku {
			oids = append(oids, der.OID(o))
		}
		exts = append(exts, ext("2.5.29.37", false, der.Seq(oids...)))
	}
	if len(b.sans) > 0 {
		exts = append(exts, ext("2.5.29.17", false, der.Seq(b.sans...)))
	}
	if b.keyIDs {
		exts = append(exts, ext("2.5.29.14", false, der.Octets(KeyID(b.key))))
		if b.issuerCert != nil {
			exts = append(exts, ext("2.5.29.35", false, der.Seq(der.Context(0, false, KeyID(b.issuerCert.PublicKey)))))
		}
	}
	exts = append(exts, b.extra...)
	issuerName := name(b.cn, b.subjectExtra)
	if b.issuerCert != nil {
		issuerName = b.issuerCert.RawSubject
	}
	alg := der.Seq(der.OID("1.2.840.10045.4.3.2"))
	tbs := der.Seq(der.Context(0, true, der.IntN(2)), der.Int(b.serial), alg, issuerName,
		der.Seq(mustTime(b.notBefore), mustTime(b.notAfter)), name(b.cn, b.subjectExtra), SPKI(b.key),
		der.Context(3, true, der.Seq(exts...)))
	h := sha256.Sum256(tbs)
	sig, err := ecdsa.SignASN1(rand.Reader, b.issuerKey, h[:])
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der.Seq(tbs, alg, der.Bits(sig)))
	if err != nil {
		panic(err)
	}
	return c
}

// InMemoryIssuer é um DeviceCertificateIssuer em memória sobre uma Ca, para os testes da matrícula
// e da CRL. Guarda as revogações como RevokedEntry. Tamper simula uma CA que foge do perfil.
type InMemoryIssuer struct {
	ca     Ca
	clock  func() time.Time
	tamper func(*CertBuilder) *CertBuilder

	mu         sync.Mutex
	issued     []*pki.IssuedCertificate
	revoked    []pki.RevokedEntry
	failRevoke bool
}

// NewInMemoryIssuer cria o emissor; tamper pode ser nil.
func NewInMemoryIssuer(ca Ca, clock func() time.Time, tamper func(*CertBuilder) *CertBuilder) *InMemoryIssuer {
	return &InMemoryIssuer{ca: ca, clock: clock, tamper: tamper}
}

// Issue implementa pki.DeviceCertificateIssuer.
func (m *InMemoryIssuer) Issue(csr []byte, deviceID string, v pki.Validity) (*pki.IssuedCertificate, error) {
	parsed, err := pki.ParseCSR(csr)
	if err != nil {
		return nil, &pki.IssuanceError{Reason: pki.Refused, Message: "bad CSR", Cause: err}
	}
	b := DeviceCert(m.ca, parsed.PublicKey, deviceID, v.NotBefore, v.NotAfter)
	if m.tamper != nil {
		b = m.tamper(b)
	}
	out := &pki.IssuedCertificate{Certificate: b.Build(), Chain: []*x509.Certificate{m.ca.Certificate}}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.issued = append(m.issued, out)
	return out, nil
}

// Revoke implementa pki.DeviceCertificateIssuer.
func (m *InMemoryIssuer) Revoke(serial *big.Int, reason pki.RevocationReason) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failRevoke {
		return &pki.IssuanceError{Reason: pki.CAUnavailable, Message: "revocation down"}
	}
	var notAfter *time.Time
	for _, i := range m.issued {
		if i.Certificate.SerialNumber.Cmp(serial) == 0 {
			na := i.Certificate.NotAfter
			notAfter = &na
			break
		}
	}
	m.revoked = append(m.revoked, pki.RevokedEntry{Serial: new(big.Int).Set(serial), RevokedAt: m.clock().Truncate(time.Second),
		Reason: reason, NotAfter: notAfter})
	return nil
}

// Issued é a cópia do que foi emitido.
func (m *InMemoryIssuer) Issued() []*pki.IssuedCertificate {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*pki.IssuedCertificate(nil), m.issued...)
}

// Revoked é a cópia das revogações.
func (m *InMemoryIssuer) Revoked() []pki.RevokedEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]pki.RevokedEntry(nil), m.revoked...)
}

// FailRevocation liga ou desliga a falha de revogação.
func (m *InMemoryIssuer) FailRevocation(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failRevoke = fail
}
