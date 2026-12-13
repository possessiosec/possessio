// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"time"

	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/server"
)

// ---- CachingRegistryReader (BK-A33) ----

// MaxCacheTTL é o maior TTL do cache dos leitores.
const MaxCacheTTL = 60 * time.Second

type cacheEntry struct {
	rec     *server.DeviceRecord
	bound   bool
	expires time.Time
}

// CachingRegistryReader é o cache dos leitores: no máximo 60 s, respostas negativas incluídas. Uma entrada
// vencida nunca é servida quando o cadastro cai: a leitura falha com ErrRegistryUnavailable e quem lê falha
// fechado. A demora real da revogação é este TTL (BK-A40).
type CachingRegistryReader struct {
	inner RegistryReader
	ttl   time.Duration
	clock func() time.Time
	mu    sync.Mutex
	cache map[string]cacheEntry
}

// NewCachingRegistryReader recusa TTL negativo ou acima de 60 s.
func NewCachingRegistryReader(inner RegistryReader, ttl time.Duration, clock func() time.Time) (*CachingRegistryReader, error) {
	if inner == nil || clock == nil || ttl < 0 || ttl > MaxCacheTTL {
		return nil, errors.New("enroll: TTL do cadastro entre 0 e 60 s (BK-A33)")
	}
	return &CachingRegistryReader{inner: inner, ttl: ttl, clock: clock, cache: map[string]cacheEntry{}}, nil
}

func copyRecord(r *server.DeviceRecord) *server.DeviceRecord {
	if r == nil {
		return nil
	}
	c := *r
	c.RegisteredJKTs = slices.Clone(r.RegisteredJKTs)
	if r.CertificateX5t != nil {
		x := *r.CertificateX5t
		c.CertificateX5t = &x
	}
	return &c
}

func (c *CachingRegistryReader) cached(key string, load func() (cacheEntry, error)) (cacheEntry, error) {
	now := c.clock()
	c.mu.Lock()
	e, ok := c.cache[key]
	if ok && now.Before(e.expires) {
		c.mu.Unlock()
		return e, nil
	}
	delete(c.cache, key)
	c.mu.Unlock()
	v, err := load()
	if err != nil {
		if !errors.Is(err, ErrRegistryUnavailable) {
			err = fmt.Errorf("%w: %v", ErrRegistryUnavailable, err)
		}
		return cacheEntry{}, err
	}
	if c.ttl > 0 {
		v.expires = now.Add(c.ttl)
		c.mu.Lock()
		c.cache[key] = v
		c.mu.Unlock()
	}
	return v, nil
}

func (c *CachingRegistryReader) find(key string, f func() (*server.DeviceRecord, error)) (*server.DeviceRecord, error) {
	e, err := c.cached(key, func() (cacheEntry, error) {
		r, err := f()
		return cacheEntry{rec: copyRecord(r)}, err
	})
	return copyRecord(e.rec), err
}

func (c *CachingRegistryReader) FindByJKT(j string) (*server.DeviceRecord, error) {
	return c.find("jkt:"+j, func() (*server.DeviceRecord, error) { return c.inner.FindByJKT(j) })
}

func (c *CachingRegistryReader) FindByDeviceID(id string) (*server.DeviceRecord, error) {
	return c.find("id:"+id, func() (*server.DeviceRecord, error) { return c.inner.FindByDeviceID(id) })
}

func (c *CachingRegistryReader) FindByX5t(x string) (*server.DeviceRecord, error) {
	return c.find("x5t:"+x, func() (*server.DeviceRecord, error) { return c.inner.FindByX5t(x) })
}

func (c *CachingRegistryReader) HasBoundDevice(sub string) (bool, error) {
	e, err := c.cached("sub:"+sub, func() (cacheEntry, error) {
		b, err := c.inner.HasBoundDevice(sub)
		return cacheEntry{bound: b}, err
	})
	return e.bound, err
}

// Observe não passa pelo cache e uma falha nela não sobe: não pode mudar a decisão.
func (c *CachingRegistryReader) Observe(o Observation) error {
	_ = c.inner.Observe(o) // melhor esforço; a decisão já foi tomada
	return nil
}

// InvalidateAll esvazia o cache (por exemplo, ao receber o evento de revogação).
func (c *CachingRegistryReader) InvalidateAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.cache)
}

// ---- PkiCertificateIssuer ----

// PkiCertificateIssuer liga a matrícula ao go/pki. Passe um pki.CheckedIssuer em volta do StepCaIssuer: ele
// confere cada certificado contra o perfil e revoga o que fugir dele (BK-A17), e a matrícula recusa com
// ISSUANCE_FAILED sem escrever no cadastro. issuingCA é lida a cada emissão, para seguir a troca de I1 para I2.
type PkiCertificateIssuer struct {
	delegate  pki.DeviceCertificateIssuer
	issuingCA func() *x509.Certificate
}

// NewPkiCertificateIssuer monta o adaptador.
func NewPkiCertificateIssuer(delegate pki.DeviceCertificateIssuer, issuingCA func() *x509.Certificate) *PkiCertificateIssuer {
	return &PkiCertificateIssuer{delegate, issuingCA}
}

func (p *PkiCertificateIssuer) Issue(r IssuanceRequest) (*IssuedCertificate, error) {
	v, err := pki.NewValidity(r.NotBefore, r.NotAfter)
	if err != nil {
		return nil, err
	}
	out, err := p.delegate.Issue(r.CSRDER, r.DeviceID, v)
	if err != nil {
		return nil, fmt.Errorf("CA: %w", err)
	}
	chain := make([][]byte, 0, len(out.Chain))
	for _, c := range out.Chain {
		chain = append(chain, slices.Clone(c.Raw))
	}
	c := out.Certificate
	return &IssuedCertificate{DER: slices.Clone(c.Raw), Chain: chain, Serial: c.SerialNumber.Text(16), NotBefore: c.NotBefore, NotAfter: c.NotAfter}, nil
}

// Revoke traduz a causa: renovação é superseded, prazo de atestação perdido é privilegeWithdrawn, e o
// resto cessationOfOperation.
func (p *PkiCertificateIssuer) Revoke(serial string, cause RevocationCause) error {
	n, ok := new(big.Int).SetString(serial, 16)
	if !ok || n.Sign() <= 0 {
		return errors.New("enroll: série inválida")
	}
	reason := pki.CessationOfOperation
	switch cause {
	case Superseded:
		reason = pki.Superseded
	case AttestationMissing:
		reason = pki.PrivilegeWithdrawn
	}
	if err := p.delegate.Revoke(n, reason); err != nil {
		return fmt.Errorf("CA: %w", err)
	}
	return nil
}

func (p *PkiCertificateIssuer) IssuingCANotAfter() (time.Time, error) {
	c := p.issuingCA()
	if c == nil {
		return time.Time{}, errors.New("enroll: sem intermediária emissora")
	}
	return c.NotAfter, nil
}
