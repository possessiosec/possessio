// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// O BuildCRL não guarda estado: quem garante que o cRLNumber de cada intermediária só cresce (BK-A27) é o
// CRLPublisher, com o último número persistido num CRLNumberStore. A detecção do lado de quem lê (BK-A28) é o
// InspectCRLAgainst e o CRLMonitor, com estado próprio. Decisão C do mantenedor (2026-11-29), ST-193.

var (
	// ErrCRLNumberRegression: o número pedido é menor ou igual ao último publicado para a intermediária.
	ErrCRLNumberRegression = errors.New("pki: cRLNumber não cresce")
	// ErrCRLNumberConflict: o contador mudou entre a leitura e a gravação (compare-and-set perdido).
	ErrCRLNumberConflict = errors.New("pki: o contador de cRLNumber mudou no meio")
	// ErrCRLNumberStore: o armazenamento do contador falhou ou guarda estado inválido. Sem contador legível,
	// nenhuma CRL sai (falha fechado).
	ErrCRLNumberStore = errors.New("pki: armazenamento do cRLNumber")
)

// maxCRLNumberBits: o cRLNumber cabe em 20 octetos de INTEGER DER (RFC 5280 §5.2.3).
const maxCRLNumberBits = 159

// CRLRecord é o último cRLNumber de uma intermediária e, quando conhecido, o SHA-256 do tbsCertList daquela
// CRL (para distinguir a mesma CRL baixada de novo de outra CRL com o mesmo número).
type CRLRecord struct {
	Number    *big.Int
	TBSDigest []byte // 32 bytes ou nil
}

// CRLNumberStore guarda o último CRLRecord por intermediária. A chave é IssuerKey (o keyIdentifier da
// intermediária em hexadecimal minúsculo, o mesmo que vai no AKI da CRL).
type CRLNumberStore interface {
	// Load devolve o registro, ou nil sem erro quando a intermediária nunca publicou.
	Load(issuer string) (*CRLRecord, error)
	// CompareAndSet grava rec se o número atual for old (nil = ausente); senão ErrCRLNumberConflict. rec.Number
	// menor que old é ErrCRLNumberRegression; igual só atualiza o resumo.
	CompareAndSet(issuer string, old *big.Int, rec CRLRecord) error
}

// IssuerKey é a chave do contador de uma intermediária: o keyIdentifier que o BuildCRL põe no AKI, em hex.
func IssuerKey(issuer *x509.Certificate) (string, error) {
	if issuer == nil {
		return "", invalid("intermediária ausente")
	}
	kid, err := KeyIdentifier(issuer)
	if err != nil {
		return "", invalid(err.Error())
	}
	return hex.EncodeToString(kid), nil
}

func validNumber(n *big.Int) error {
	if n == nil || n.Sign() <= 0 {
		return invalid("cRLNumber precisa ser positivo")
	}
	if n.BitLen() > maxCRLNumberBits {
		return invalid("cRLNumber acima de 20 octetos (RFC 5280 §5.2.3)")
	}
	return nil
}

func current(r *CRLRecord) *big.Int {
	if r == nil {
		return nil
	}
	return r.Number
}

func tbsDigest(crl []byte) (*x509.RevocationList, []byte, error) {
	c, err := x509.ParseRevocationList(crl)
	if err != nil {
		return nil, nil, err
	}
	d := sha256.Sum256(c.RawTBSRevocationList)
	return c, d[:], nil
}

// CRLSeen lê de uma CRL a chave da intermediária (pelo AKI) e o registro (número e resumo do tbsCertList).
func CRLSeen(crl []byte) (string, CRLRecord, error) {
	c, d, err := tbsDigest(crl)
	if err != nil {
		return "", CRLRecord{}, fmt.Errorf("%w: CRL ilegível: %v", ErrInvalidCRL, err)
	}
	if len(c.AuthorityKeyId) == 0 {
		return "", CRLRecord{}, invalid("CRL sem authorityKeyIdentifier")
	}
	if err := validNumber(c.Number); err != nil {
		return "", CRLRecord{}, err
	}
	return hex.EncodeToString(c.AuthorityKeyId), CRLRecord{Number: c.Number, TBSDigest: d}, nil
}

// CRLPublisher é o possessio-crl com memória: reserva o próximo cRLNumber da intermediária no armazenamento
// ANTES de assinar e só então chama o BuildCRL (BK-A27). Uma assinatura que falha queima o número (o próximo
// pula); nunca o repete. Num processo, um mutex serializa as publicações; entre processos, o compare-and-set
// do armazenamento garante que dois publicadores nunca saem com o mesmo número.
type CRLPublisher struct {
	store CRLNumberStore
	mu    sync.Mutex
}

// NewCRLPublisher usa store como contador.
func NewCRLPublisher(store CRLNumberStore) *CRLPublisher { return &CRLPublisher{store: store} }

func (p *CRLPublisher) load(issuer *x509.Certificate) (string, *CRLRecord, error) {
	key, err := IssuerKey(issuer)
	if err != nil {
		return "", nil, err
	}
	r, err := p.store.Load(key)
	if err != nil {
		return "", nil, storeErr(err)
	}
	return key, r, nil
}

func storeErr(err error) error {
	if err == nil || errors.Is(err, ErrInvalidCRL) || errors.Is(err, ErrCRLNumberStore) || errors.Is(err, ErrCRLNumberConflict) || errors.Is(err, ErrCRLNumberRegression) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrCRLNumberStore, err)
}

// Last é o último registro da intermediária (nil se nunca publicou).
func (p *CRLPublisher) Last(issuer *x509.Certificate) (*CRLRecord, error) {
	_, r, err := p.load(issuer)
	return r, err
}

// Next é o último + 1 (1 se não houver). Só consulta; quem reserva é Publish ou Accept.
func (p *CRLPublisher) Next(issuer *x509.Certificate) (*big.Int, error) {
	_, r, err := p.load(issuer)
	if err != nil {
		return nil, err
	}
	return next(r), nil
}

func next(r *CRLRecord) *big.Int {
	if r == nil {
		return big.NewInt(1)
	}
	return new(big.Int).Add(r.Number, big.NewInt(1))
}

// Accept reserva n para a intermediária se n for maior que o último; menor ou igual é ErrCRLNumberRegression.
func (p *CRLPublisher) Accept(issuer *x509.Certificate, n *big.Int) error {
	if err := validNumber(n); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.accept(issuer, n)
}

func (p *CRLPublisher) accept(issuer *x509.Certificate, n *big.Int) error {
	key, r, err := p.load(issuer)
	if err != nil {
		return err
	}
	if r != nil && n.Cmp(r.Number) <= 0 {
		return fmt.Errorf("%w: nº %s pedido, último %s", ErrCRLNumberRegression, n, r.Number)
	}
	return storeErr(p.store.CompareAndSet(key, current(r), CRLRecord{Number: new(big.Int).Set(n)}))
}

// Publish reserva o próximo número da intermediária do signer, assina a CRL e grava o resumo do tbsCertList.
// Devolve a CRL em DER e o número usado. Perder o compare-and-set para outro publicador relê e tenta de novo.
func (p *CRLPublisher) Publish(signer CaSigner, thisUpdate, nextUpdate time.Time, entries []RevokedEntry) ([]byte, *big.Int, error) {
	if signer == nil || signer.Certificate() == nil {
		return nil, nil, invalid("signer sem certificado")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var err error
	for range 8 {
		key, r, lerr := p.load(signer.Certificate())
		if lerr != nil {
			return nil, nil, lerr
		}
		n := next(r)
		if err = validNumber(n); err != nil {
			return nil, nil, err
		}
		if err = storeErr(p.store.CompareAndSet(key, current(r), CRLRecord{Number: n})); errors.Is(err, ErrCRLNumberConflict) {
			continue
		} else if err != nil {
			return nil, nil, err
		}
		crl, err := p.build(signer, n, thisUpdate, nextUpdate, entries)
		return crl, n, err
	}
	return nil, nil, err
}

// PublishNumber publica com o número n escolhido por quem chama; n menor ou igual ao último é recusado com
// ErrCRLNumberRegression antes de qualquer assinatura.
func (p *CRLPublisher) PublishNumber(signer CaSigner, n *big.Int, thisUpdate, nextUpdate time.Time, entries []RevokedEntry) ([]byte, error) {
	if signer == nil || signer.Certificate() == nil {
		return nil, invalid("signer sem certificado")
	}
	if err := validNumber(n); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.accept(signer.Certificate(), n); err != nil {
		return nil, err
	}
	return p.build(signer, n, thisUpdate, nextUpdate, entries)
}

// build assina com o número já reservado e grava o resumo. Se outro publicador já reservou um número maior,
// o resumo deste fica sem gravar; o número continua único.
func (p *CRLPublisher) build(signer CaSigner, n *big.Int, thisUpdate, nextUpdate time.Time, entries []RevokedEntry) ([]byte, error) {
	crl, err := BuildCRL(signer, n, thisUpdate, nextUpdate, entries)
	if err != nil {
		return nil, err
	}
	key, err := IssuerKey(signer.Certificate())
	if err != nil {
		return nil, err
	}
	_, d, err := tbsDigest(crl)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCRLSignature, err)
	}
	if err := p.store.CompareAndSet(key, n, CRLRecord{Number: n, TBSDigest: d}); err != nil &&
		!errors.Is(err, ErrCRLNumberConflict) {
		return nil, storeErr(err)
	}
	return crl, nil
}

// InspectCRLAgainst é o InspectCRL mais a conferência contra o último registro visto para a MESMA
// intermediária (prev; nil = sem histórico, igual ao InspectCRL). Aponta como erro CRL_NUMBER_REGRESSION
// (número menor que o anterior), CRL_NUMBER_REPEATED (mesmo número com outro tbsCertList; só quando prev traz
// o resumo) e NO_CRL_NUMBER (CRL sem cRLNumber legível). A mesma CRL baixada de novo passa (BK-A28, ST-193).
func InspectCRLAgainst(crl []byte, trusted []*x509.Certificate, now time.Time, prev *CRLRecord) []Finding {
	out := InspectCRL(crl, trusted, now)
	if prev == nil || prev.Number == nil {
		return out
	}
	c, d, err := tbsDigest(crl)
	if err != nil {
		return out // UNPARSEABLE já está em out
	}
	if c.Number == nil || c.Number.Sign() <= 0 {
		return append(out, errorf("NO_CRL_NUMBER", "a CRL não tem cRLNumber positivo"))
	}
	switch c.Number.Cmp(prev.Number) {
	case -1:
		out = append(out, errorf("CRL_NUMBER_REGRESSION", fmt.Sprintf(
			"cRLNumber %s menor que o último visto %s para a intermediária: CRL velha republicada (BK-A27)", c.Number, prev.Number)))
	case 0:
		if len(prev.TBSDigest) > 0 && !bytes.Equal(prev.TBSDigest, d) {
			out = append(out, errorf("CRL_NUMBER_REPEATED", fmt.Sprintf(
				"cRLNumber %s repetido com outro conteúdo (BK-A27)", c.Number)))
		}
	}
	return out
}

// CRLMonitor é o monitor do lado do edge (BK-A28) com estado: guarda num CRLNumberStore próprio (separado do
// publicador) o último registro de cada intermediária e aponta quando o número regride. Só uma CRL que passa
// em todas as checagens (emissor confiado, assinatura válida) move o estado, para uma CRL forjada não
// envenenar o histórico.
type CRLMonitor struct {
	store CRLNumberStore
	mu    sync.Mutex
}

// NewCRLMonitor usa store como memória do monitor.
func NewCRLMonitor(store CRLNumberStore) *CRLMonitor { return &CRLMonitor{store: store} }

// Observe confere a CRL contra o histórico e, se ela passa e avança, grava. O erro é só do armazenamento.
func (m *CRLMonitor) Observe(crl []byte, trusted []*x509.Certificate, now time.Time) ([]Finding, error) {
	key, rec, err := CRLSeen(crl)
	if err != nil {
		fs := InspectCRL(crl, trusted, now)
		if Passes(fs) {
			fs = append(fs, errorf("NO_CRL_NUMBER", "a CRL não tem cRLNumber ou authorityKeyIdentifier válidos"))
		}
		return fs, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, err := m.store.Load(key)
	if err != nil {
		return nil, storeErr(err)
	}
	fs := InspectCRLAgainst(crl, trusted, now, prev)
	if !Passes(fs) {
		return fs, nil
	}
	if prev == nil || rec.Number.Cmp(prev.Number) > 0 || (len(prev.TBSDigest) == 0 && rec.Number.Cmp(prev.Number) == 0) {
		if err := m.store.CompareAndSet(key, current(prev), rec); err != nil {
			return fs, storeErr(err)
		}
	}
	return fs, nil
}

// MemoryCRLNumberStore é o contador em memória (testes e bateria). Não sobrevive ao processo: em produção use
// FileCRLNumberStore ou o PostgreSQL do cadastro (enroll.PostgresCRLNumberStore).
type MemoryCRLNumberStore struct {
	mu sync.Mutex
	m  map[string]CRLRecord
}

// NewMemoryCRLNumberStore começa vazio.
func NewMemoryCRLNumberStore() *MemoryCRLNumberStore {
	return &MemoryCRLNumberStore{m: map[string]CRLRecord{}}
}

// Load implementa CRLNumberStore.
func (s *MemoryCRLNumberStore) Load(issuer string) (*CRLRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[issuer]
	if !ok {
		return nil, nil
	}
	return copyRecord(r), nil
}

// CompareAndSet implementa CRLNumberStore.
func (s *MemoryCRLNumberStore) CompareAndSet(issuer string, old *big.Int, rec CRLRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.m[issuer]
	if err := casCheck(ok, cur.Number, old, rec); err != nil {
		return err
	}
	s.m[issuer] = *copyRecord(rec)
	return nil
}

func copyRecord(r CRLRecord) *CRLRecord {
	return &CRLRecord{Number: new(big.Int).Set(r.Number), TBSDigest: bytes.Clone(r.TBSDigest)}
}

// casCheck é a regra comum do compare-and-set.
func casCheck(present bool, cur, old *big.Int, rec CRLRecord) error {
	if err := validNumber(rec.Number); err != nil {
		return err
	}
	if rec.TBSDigest != nil && len(rec.TBSDigest) != sha256.Size {
		return fmt.Errorf("%w: resumo do tbsCertList com %d bytes", ErrCRLNumberStore, len(rec.TBSDigest))
	}
	switch {
	case old == nil && present:
		return fmt.Errorf("%w: esperava ausente, há o nº %s", ErrCRLNumberConflict, cur)
	case old != nil && !present:
		return fmt.Errorf("%w: esperava o nº %s, não há registro", ErrCRLNumberConflict, old)
	case old != nil && cur.Cmp(old) != 0:
		return fmt.Errorf("%w: esperava o nº %s, há o nº %s", ErrCRLNumberConflict, old, cur)
	case old != nil && rec.Number.Cmp(old) < 0:
		return fmt.Errorf("%w: nº %s depois do %s", ErrCRLNumberRegression, rec.Number, old)
	}
	return nil
}
