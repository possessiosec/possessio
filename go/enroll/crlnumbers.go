// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"possessiosec.com/possessio/go/pki"
)

// PostgresCRLNumberStore é o contador de cRLNumber do possessio-crl (pki.CRLNumberStore) no PostgreSQL do
// cadastro, tabela possessio_crl_numbers (deploy/sql/enroll-write-side.sql). Serve quando mais de uma
// instância publica: o compare-and-set é um UPDATE ... WHERE crl_number = anterior (ou INSERT ... ON CONFLICT
// DO NOTHING), atômico no banco. O papel da matrícula não tem DELETE na tabela, e um gatilho recusa número
// menor (BK-A27, ST-193). Erro de banco vira pki.ErrCRLNumberStore; nenhuma linha mexida, ErrCRLNumberConflict.
type PostgresCRLNumberStore struct{ db crlDB }

// crlDB é o pedaço do pgx que o contador usa (o pool em produção, um falso nos testes sem banco).
type crlDB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// NewPostgresCRLNumberStore usa o pool do cadastro (o mesmo de NewPostgresEnrollmentStore).
func NewPostgresCRLNumberStore(pool *pgxpool.Pool) *PostgresCRLNumberStore {
	return &PostgresCRLNumberStore{db: pool}
}

// CRLNumbers é o contador de cRLNumber sobre o mesmo pool do cadastro.
func (s *PostgresEnrollmentStore) CRLNumbers() *PostgresCRLNumberStore {
	return NewPostgresCRLNumberStore(s.pool)
}

const (
	crlLoadSQL   = "SELECT crl_number::text, tbs_sha256 FROM possessio_crl_numbers WHERE issuer_key = $1"
	crlInsertSQL = "INSERT INTO possessio_crl_numbers (issuer_key, crl_number, tbs_sha256, updated_at) " +
		"VALUES ($1, $2::numeric, $3, now()) ON CONFLICT (issuer_key) DO NOTHING"
	crlUpdateSQL = "UPDATE possessio_crl_numbers SET crl_number = $3::numeric, tbs_sha256 = $4, updated_at = now() " +
		"WHERE issuer_key = $1 AND crl_number = $2::numeric AND $3::numeric >= crl_number"
)

func crlStoreErr(err error) error {
	return fmt.Errorf("%w: %v", pki.ErrCRLNumberStore, err)
}

// Load implementa pki.CRLNumberStore.
func (s *PostgresCRLNumberStore) Load(issuer string) (*pki.CRLRecord, error) {
	ctx, cancel := ctx5()
	defer cancel()
	var num string
	var digest *string
	err := s.db.QueryRow(ctx, crlLoadSQL, issuer).Scan(&num, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, crlStoreErr(err)
	}
	n, ok := new(big.Int).SetString(num, 10)
	if !ok || n.Sign() <= 0 {
		return nil, crlStoreErr(errors.New("crl_number inválido no banco"))
	}
	r := &pki.CRLRecord{Number: n}
	if digest != nil {
		d, err := hex.DecodeString(*digest)
		if err != nil || len(d) != 32 {
			return nil, crlStoreErr(errors.New("tbs_sha256 inválido no banco"))
		}
		r.TBSDigest = d
	}
	return r, nil
}

// CompareAndSet implementa pki.CRLNumberStore.
func (s *PostgresCRLNumberStore) CompareAndSet(issuer string, old *big.Int, rec pki.CRLRecord) error {
	if rec.Number == nil || rec.Number.Sign() <= 0 {
		return fmt.Errorf("%w: cRLNumber precisa ser positivo", pki.ErrInvalidCRL)
	}
	if old != nil && rec.Number.Cmp(old) < 0 {
		return fmt.Errorf("%w: nº %s depois do %s", pki.ErrCRLNumberRegression, rec.Number, old)
	}
	if rec.TBSDigest != nil && len(rec.TBSDigest) != 32 {
		return crlStoreErr(errors.New("resumo do tbsCertList precisa ter 32 bytes"))
	}
	var digest *string
	if rec.TBSDigest != nil {
		d := hex.EncodeToString(rec.TBSDigest)
		digest = &d
	}
	ctx, cancel := ctx5()
	defer cancel()
	var tag pgconn.CommandTag
	var err error
	if old == nil {
		tag, err = s.db.Exec(ctx, crlInsertSQL, issuer, rec.Number.String(), digest)
	} else {
		tag, err = s.db.Exec(ctx, crlUpdateSQL, issuer, old.String(), rec.Number.String(), digest)
	}
	if err != nil {
		return crlStoreErr(err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: possessio_crl_numbers de %s mudou", pki.ErrCRLNumberConflict, issuer)
	}
	return nil
}
