// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"context"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
)

// Contador de cRLNumber no PostgreSQL (BK-A27, ST-193). Sem banco, um falso que executa as três consultas com a
// semântica do PostgreSQL (UPDATE condicional, INSERT ON CONFLICT DO NOTHING); com POSSESSIO_TEST_PG_URL, o banco.

type fakeCRLDB struct {
	mu   sync.Mutex
	rows map[string]fakeCRLRow
	down bool
}

type fakeCRLRow struct {
	num    *big.Int
	digest *string
}

type fakeRow struct {
	r   *fakeCRLRow
	err error
}

func (f fakeRow) Scan(dest ...any) error {
	if f.err != nil {
		return f.err
	}
	if f.r == nil {
		return pgx.ErrNoRows
	}
	*dest[0].(*string) = f.r.num.String()
	*dest[1].(**string) = f.r.digest
	return nil
}

func (f *fakeCRLDB) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return fakeRow{err: errors.New("conexão recusada")}
	}
	if sql != crlLoadSQL {
		return fakeRow{err: errors.New("consulta inesperada")}
	}
	r, ok := f.rows[args[0].(string)]
	if !ok {
		return fakeRow{}
	}
	return fakeRow{r: &r}
}

func dec(s any) *big.Int { n, _ := new(big.Int).SetString(s.(string), 10); return n }

func (f *fakeCRLDB) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return pgconn.CommandTag{}, errors.New("conexão recusada")
	}
	k := args[0].(string)
	cur, ok := f.rows[k]
	switch sql {
	case crlInsertSQL:
		if ok {
			return pgconn.NewCommandTag("INSERT 0 0"), nil
		}
		f.rows[k] = fakeCRLRow{dec(args[1]), args[2].(*string)}
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case crlUpdateSQL:
		if !ok || cur.num.Cmp(dec(args[1])) != 0 || dec(args[2]).Cmp(cur.num) < 0 {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		}
		f.rows[k] = fakeCRLRow{dec(args[2]), args[3].(*string)}
		return pgconn.NewCommandTag("UPDATE 1"), nil
	}
	return pgconn.CommandTag{}, errors.New("comando inesperado")
}

func fakeCRLStore() (*PostgresCRLNumberStore, *fakeCRLDB) {
	db := &fakeCRLDB{rows: map[string]fakeCRLRow{}}
	return &PostgresCRLNumberStore{db: db}, db
}

func checkCRLStore(t *testing.T, st pki.CRLNumberStore) {
	t.Helper()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	h := pkitest.NewHierarchy(now, 400*24*time.Hour)
	sg := h.Current.Signer()
	p := pki.NewCRLPublisher(st)
	if _, err := p.PublishNumber(sg, big.NewInt(7), now, now.Add(time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int64{5, 7} {
		if b, err := p.PublishNumber(sg, big.NewInt(n), now, now.Add(time.Hour), nil); !errors.Is(err, pki.ErrCRLNumberRegression) || b != nil {
			t.Fatalf("nº %d depois do 7: %v", n, err)
		}
	}
	r, err := p.Last(sg.Certificate())
	if err != nil || r.Number.Int64() != 7 || len(r.TBSDigest) != 32 {
		t.Fatalf("último: %+v, %v", r, err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := map[int64]bool{}
	pubs := []*pki.CRLPublisher{p, pki.NewCRLPublisher(st)} // duas instâncias sobre o mesmo banco
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(p *pki.CRLPublisher) {
			defer wg.Done()
			_, n, err := p.Publish(sg, now, now.Add(time.Hour), nil)
			mu.Lock()
			defer mu.Unlock()
			if err != nil || seen[n.Int64()] {
				t.Errorf("nº %v repetido ou erro %v", n, err)
				return
			}
			seen[n.Int64()] = true
		}(pubs[i%2])
	}
	wg.Wait()
	if n, _ := p.Next(sg.Certificate()); n.Int64() != 18 {
		t.Fatalf("Next = %v; quer 18", n)
	}
	key, _ := pki.IssuerKey(sg.Certificate())
	if err := st.CompareAndSet(key, big.NewInt(3), pki.CRLRecord{Number: big.NewInt(30)}); !errors.Is(err, pki.ErrCRLNumberConflict) {
		t.Fatalf("CAS com anterior errado: %v", err)
	}
	if err := st.CompareAndSet(key, nil, pki.CRLRecord{Number: big.NewInt(30)}); !errors.Is(err, pki.ErrCRLNumberConflict) {
		t.Fatalf("CAS com ausência esperada: %v", err)
	}
}

func TestPostgresCRLNumberStoreOnlyGrowsWithoutADatabase(t *testing.T) { // BK-A27, ST-193
	st, _ := fakeCRLStore()
	checkCRLStore(t, st)
}

func TestPostgresCRLNumberStoreDownPublishesNothing(t *testing.T) { // falha fechado
	st, db := fakeCRLStore()
	db.down = true
	now := time.Now()
	h := pkitest.NewHierarchy(now, 400*24*time.Hour)
	b, _, err := pki.NewCRLPublisher(st).Publish(h.Current.Signer(), now, now.Add(time.Hour), nil)
	if b != nil || !errors.Is(err, pki.ErrCRLNumberStore) {
		t.Fatalf("banco fora: %d bytes, %v", len(b), err)
	}
}

func TestPostgresCRLNumberStoreAgainstARealDatabase(t *testing.T) {
	url := pgURL(t)
	pgStore(t) // aplica deploy/sql
	pgExec(t, url, "TRUNCATE possessio_crl_numbers")
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	checkCRLStore(t, NewPostgresCRLNumberStore(pool))
	// o gatilho recusa voltar o número mesmo por fora do contador
	c, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(context.Background()) }()
	if _, err := c.Exec(context.Background(), "UPDATE possessio_crl_numbers SET crl_number = 1"); err == nil {
		t.Fatal("UPDATE para trás passou")
	}
}
