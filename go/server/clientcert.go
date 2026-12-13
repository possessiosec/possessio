// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// Certificado do aparelho recebido da borda (BK-EX10..EX19). O Envoy já validou a cadeia no handshake; o gate
// confere de novo, com limites próprios, para que um certificado malicioso que passe por uma falha do BoringSSL
// ou por uma configuração errada da borda não chegue ao vínculo. Ordem fixa: tamanho antes de qualquer parse,
// forma de cada certificado (algoritmo, extensões, SANs) antes de verificar assinatura, cadeia por último.

// CertLimits são os limites do certificado e da cadeia.
type CertLimits struct {
	MaxCertDER    int // bytes DER de cada certificado
	MaxChainDER   int // bytes DER somados (folha e intermediárias apresentadas)
	MaxDepth      int // certificados abaixo da raiz, folha incluída
	MaxSANs       int // DNS, e-mail, IP e URI somados
	MaxExtensions int // extensões de cada certificado
}

// DefaultCertLimits são os limites padrão: 4 KiB por certificado, 16 KiB na cadeia, intermediária e folha abaixo da raiz.
var DefaultCertLimits = CertLimits{MaxCertDER: 4096, MaxChainDER: 16384, MaxDepth: 2, MaxSANs: 8, MaxExtensions: 16}

// CertError é a recusa com motivo estável (cert.*).
type CertError struct{ Reason string }

func (e *CertError) Error() string { return e.Reason }

func certErr(r string) error { return &CertError{Reason: r} }

// PreParseCert olha só os tamanhos, sem tocar no parser (BK-EX11). chainLens são as intermediárias apresentadas,
// sem a raiz.
func PreParseCert(l CertLimits, leafLen int, chainLens []int) error {
	if leafLen == 0 {
		return certErr("cert.MALFORMED")
	}
	total := leafLen
	if leafLen > l.MaxCertDER {
		return certErr("cert.TOO_LARGE")
	}
	for _, n := range chainLens {
		if n > l.MaxCertDER {
			return certErr("cert.TOO_LARGE")
		}
		total += n
		if total > l.MaxChainDER {
			return certErr("cert.CHAIN_TOO_LARGE")
		}
	}
	if 1+len(chainLens) > l.MaxDepth {
		return certErr("cert.CHAIN_TOO_DEEP")
	}
	return nil
}

// Assinaturas aceitas em qualquer posição: nunca SHA-1, MD5, MD2 nem Ed25519 (BK-EX15).
var allowedSignatures = map[x509.SignatureAlgorithm]bool{
	x509.ECDSAWithSHA256: true, x509.ECDSAWithSHA384: true,
	x509.SHA256WithRSA: true, x509.SHA384WithRSA: true,
	x509.SHA256WithRSAPSS: true, x509.SHA384WithRSAPSS: true,
}

// keyAllowed: folha só ECDSA P-256 ou P-384 (chave de hardware do aparelho); CA também RSA de 2048 a 4096 bits.
func keyAllowed(c *x509.Certificate, ca bool) bool {
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256() || k.Curve == elliptic.P384()
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		return ca && bits >= 2048 && bits <= 4096
	}
	return false
}

func shape(l CertLimits, c *x509.Certificate, ca bool) error {
	if !keyAllowed(c, ca) || !allowedSignatures[c.SignatureAlgorithm] {
		return certErr("cert.ALGORITHM")
	}
	if len(c.UnhandledCriticalExtensions) > 0 {
		return certErr("cert.UNKNOWN_CRITICAL_EXTENSION")
	}
	if len(c.Extensions) > l.MaxExtensions {
		return certErr("cert.TOO_MANY_EXTENSIONS")
	}
	if len(c.DNSNames)+len(c.EmailAddresses)+len(c.IPAddresses)+len(c.URIs) > l.MaxSANs {
		return certErr("cert.TOO_MANY_SANS")
	}
	return nil
}

func parse(der []byte) (*x509.Certificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, certErr("cert.MALFORMED")
	}
	return c, nil
}

// CheckCertShape aplica tamanho e forma da folha sem verificar a cadeia: o que vale quando o gate não tem a CA
// de aparelhos (laboratório) (BK-EX13).
func CheckCertShape(l CertLimits, der []byte) (*x509.Certificate, error) {
	if err := PreParseCert(l, len(der), nil); err != nil {
		return nil, err
	}
	c, err := parse(der)
	if err != nil {
		return nil, err
	}
	if err := shape(l, c, false); err != nil {
		return nil, err
	}
	return c, nil
}

// ClientCertPolicy verifica a folha contra a CA de aparelhos configurada, e só ela (BK-EX12).
type ClientCertPolicy struct {
	limits  CertLimits
	roots   *x509.CertPool
	anchors map[string]bool // DER das âncoras autoassinadas (raízes)
	clock   Clock
}

// NewClientCertPolicy lê o PEM da CA de aparelhos (raiz e as intermediárias em sobreposição, BK-A21). Recusa
// pool vazio, bloco que não seja CERTIFICATE, certificado sem CA:TRUE e âncora com algoritmo fora da política.
func NewClientCertPolicy(caPEM []byte, l CertLimits, clock Clock) (*ClientCertPolicy, error) {
	if l.MaxCertDER <= 0 || l.MaxChainDER <= 0 || l.MaxDepth <= 0 || l.MaxSANs <= 0 || l.MaxExtensions <= 0 {
		return nil, errors.New("limites do certificado precisam ser positivos")
	}
	p := &ClientCertPolicy{limits: l, roots: x509.NewCertPool(), anchors: map[string]bool{}, clock: clock}
	n := 0
	for rest := caPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("CA de aparelhos: bloco PEM %q", b.Type)
		}
		if len(b.Bytes) > l.MaxCertDER {
			return nil, errors.New("CA de aparelhos: certificado acima do limite")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("CA de aparelhos: %w", err)
		}
		if !c.BasicConstraintsValid || !c.IsCA {
			return nil, fmt.Errorf("CA de aparelhos: %q não é CA", c.Subject.CommonName)
		}
		if err := shape(l, c, true); err != nil {
			return nil, fmt.Errorf("CA de aparelhos: %q: %w", c.Subject.CommonName, err)
		}
		p.roots.AddCert(c)
		if selfSigned(c) {
			p.anchors[string(c.Raw)] = true
		}
		n++
	}
	if n == 0 {
		return nil, errors.New("CA de aparelhos vazia")
	}
	return p, nil
}

func selfSigned(c *x509.Certificate) bool {
	return c.CheckSignatureFrom(c) == nil && string(c.RawIssuer) == string(c.RawSubject)
}

// Limits devolve os limites em uso.
func (p *ClientCertPolicy) Limits() CertLimits { return p.limits }

// Check verifica a folha e as intermediárias apresentadas (sem a raiz). Devolve a folha verificada.
func (p *ClientCertPolicy) Check(leaf []byte, chain [][]byte) (*x509.Certificate, error) {
	lens := make([]int, len(chain))
	for i, c := range chain {
		lens[i] = len(c)
	}
	if err := PreParseCert(p.limits, len(leaf), lens); err != nil {
		return nil, err
	}
	l, err := parse(leaf)
	if err != nil {
		return nil, err
	}
	if err := shape(p.limits, l, false); err != nil {
		return nil, err
	}
	inter := x509.NewCertPool()
	for _, der := range chain {
		c, err := parse(der)
		if err != nil {
			return nil, err
		}
		if err := shape(p.limits, c, true); err != nil {
			return nil, err
		}
		inter.AddCert(c)
	}
	chains, err := l.Verify(x509.VerifyOptions{Roots: p.roots, Intermediates: inter, CurrentTime: p.clock(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return nil, certErr("cert.UNTRUSTED")
	}
	best := -1
	for _, ch := range chains {
		d := len(ch) // âncora intermediária: há uma raiz acima dela
		if p.anchors[string(ch[len(ch)-1].Raw)] {
			d-- // âncora é a raiz
		}
		if best < 0 || d < best {
			best = d
		}
	}
	if best > p.limits.MaxDepth {
		return nil, certErr("cert.CHAIN_TOO_DEEP")
	}
	return l, nil
}
