// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"context"
	"fmt"
	neturl "net/url"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"possessiosec.com/possessio/go/server"
)

const (
	byJKT = "SELECT k.device_id, k.sub, k.jkt, k.x5t_s256, k.state FROM possessio_gate_device_keys k " +
		"WHERE k.device_id = (SELECT device_id FROM possessio_gate_device_keys WHERE jkt = $1 LIMIT 1)"
	// BK-X3: "já foi vinculado". Aparelho revogado ou suspenso continua contando; só o que nunca chegou a valer
	// (pending_attestation) fica de fora. Revogar o aparelho roubado não devolve o usuário ao caminho sem prova.
	bound   = "SELECT 1 FROM possessio_gate_device_keys WHERE sub = $1 AND state IN ('active', 'suspended', 'revoked') LIMIT 1"
	observe = "INSERT INTO possessio_binding_observations (at, device_id, sub, jkt, x5t_s256, route_id, outcome) VALUES ($1,$2,$3,$4,$5,$6,$7)"
)

// PostgresRegistry é o lado de leitura do cadastro (S-0006, BK-A33) com o papel possessio_gate.
type PostgresRegistry struct{ pool *pgxpool.Pool }

// NewPostgresRegistry abre o pool (até 8 conexões).
func NewPostgresRegistry(url string) (*PostgresRegistry, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		// A URL leva a senha lida de POSSESSIO_REGISTRY_PASSWORD_FILE: o erro sai com ela mascarada e sem o
		// texto do pgx, que cita a string de conexão.
		return nil, fmt.Errorf("URL do PostgreSQL inválida: %s", redactedURL(url))
	}
	cfg.MaxConns = 8
	cfg.ConnConfig.ConnectTimeout = 2 * time.Second
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		return nil, err
	}
	return &PostgresRegistry{pool}, nil
}

// QueryTimeout fica abaixo dos 250 ms do ext_authz do Envoy (R4): consulta lenta vira unavailable.REGISTRY, não
// timeout do Envoy. A observação, fora do caminho da requisição, usa ObserveTimeout.
const (
	QueryTimeout   = 120 * time.Millisecond
	ObserveTimeout = 2 * time.Second
)

func ctxQuery() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), QueryTimeout)
}

func ctx2s() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), ObserveTimeout)
}

// FindByJKT devolve o aparelho com todas as suas chaves.
func (p *PostgresRegistry) FindByJKT(jkt string) (*server.DeviceRecord, error) {
	ctx, cancel := ctxQuery()
	defer cancel()
	rows, err := p.pool.Query(ctx, byJKT, jkt)
	if err != nil {
		return nil, fmt.Errorf("%w: registry: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	var d *server.DeviceRecord
	for rows.Next() {
		var id, sub, k, state string
		var x5t *string
		if err := rows.Scan(&id, &sub, &k, &x5t, &state); err != nil {
			return nil, fmt.Errorf("%w: registry: %v", ErrUnavailable, err)
		}
		if d == nil {
			d = &server.DeviceRecord{DeviceID: id, Subject: sub}
		}
		d.RegisteredJKTs = append(d.RegisteredJKTs, k)
		d.CertificateX5t, d.Active = x5t, state == "active"
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: registry: %v", ErrUnavailable, err)
	}
	return d, nil
}

// HasBoundDevice — o usuário tem ou já teve aparelho vinculado (BK-X3).
func (p *PostgresRegistry) HasBoundDevice(sub string) (bool, error) {
	ctx, cancel := ctxQuery()
	defer cancel()
	rows, err := p.pool.Query(ctx, bound, sub)
	if err != nil {
		return false, fmt.Errorf("%w: registry: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	return rows.Next(), rows.Err()
}

// Observe anexa a observação; falha não muda o veredito.
func (p *PostgresRegistry) Observe(o Observation) {
	ctx, cancel := ctx2s()
	defer cancel()
	_, _ = p.pool.Exec(ctx, observe, o.At, o.DeviceID, o.Sub, o.JKT, o.X5t, o.RouteID, o.Outcome)
}

// CachingRegistry é o cache de leitura de no máximo 60 s (BK-E22); falha nunca é guardada.
type CachingRegistry struct {
	Inner Registry
	TTL   time.Duration
	Clock server.Clock
	mu    sync.RWMutex
	byJKT map[string]cached[*server.DeviceRecord]
	bound map[string]cached[bool]
}

type cached[T any] struct {
	v  T
	at time.Time
}

// NewCachingRegistry com ttl ≤ 60 s.
func NewCachingRegistry(inner Registry, ttl time.Duration, clock server.Clock) *CachingRegistry {
	if ttl > 60*time.Second || ttl < 0 {
		panic("cache do cadastro entre 0 e 60 s")
	}
	return &CachingRegistry{Inner: inner, TTL: ttl, Clock: clock, byJKT: map[string]cached[*server.DeviceRecord]{}, bound: map[string]cached[bool]{}}
}

func (c *CachingRegistry) FindByJKT(jkt string) (*server.DeviceRecord, error) {
	now := c.Clock()
	c.mu.RLock()
	e, ok := c.byJKT[jkt]
	c.mu.RUnlock()
	if ok && now.Sub(e.at) < c.TTL {
		return e.v, nil
	}
	v, err := c.Inner.FindByJKT(jkt)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.byJKT[jkt] = cached[*server.DeviceRecord]{v, now}
	c.byJKT = bounded(c.byJKT, now, c.TTL)
	c.mu.Unlock()
	return v, nil
}

func (c *CachingRegistry) HasBoundDevice(sub string) (bool, error) {
	now := c.Clock()
	c.mu.RLock()
	e, ok := c.bound[sub]
	c.mu.RUnlock()
	if ok && now.Sub(e.at) < c.TTL {
		return e.v, nil
	}
	v, err := c.Inner.HasBoundDevice(sub)
	if err != nil {
		return false, err
	}
	c.mu.Lock()
	c.bound[sub] = cached[bool]{v, now}
	c.bound = bounded(c.bound, now, c.TTL)
	c.mu.Unlock()
	return v, nil
}

func (c *CachingRegistry) Observe(o Observation) { c.Inner.Observe(o) }

// MemoryRegistry é o cadastro em memória (só laboratório).
type MemoryRegistry struct{ Devices []*server.DeviceRecord }

func (m *MemoryRegistry) FindByJKT(jkt string) (*server.DeviceRecord, error) {
	for _, d := range m.Devices {
		for _, k := range d.RegisteredJKTs {
			if k == jkt {
				return d, nil
			}
		}
	}
	return nil, nil
}

func (m *MemoryRegistry) HasBoundDevice(sub string) (bool, error) {
	// BK-X3: aparelho inativo no cadastro em memória é aparelho que já foi vinculado (revogado ou suspenso).
	for _, d := range m.Devices {
		if d.Subject == sub {
			return true, nil
		}
	}
	return false, nil
}

func (m *MemoryRegistry) Observe(Observation) {}

// redactedURL é a URL do PostgreSQL com a senha mascarada, para mensagem de erro; a que não se lê vira um
// aviso sem conteúdo.
func redactedURL(s string) string {
	u, err := neturl.Parse(s)
	if err != nil {
		return "(URL ilegível)"
	}
	return u.Redacted()
}

// maxCached limita cada mapa do cache: as chaves vêm do cliente (sujeitos de tokens não verificados), então sem
// limite a memória cresce sem fim. Passou do limite: sai o vencido; se nem assim couber, o cache recomeça vazio.
const maxCached = 100_000

func bounded[V any](m map[string]cached[V], now time.Time, ttl time.Duration) map[string]cached[V] {
	if len(m) <= maxCached {
		return m
	}
	for k, e := range m {
		if now.Sub(e.at) >= ttl {
			delete(m, k)
		}
	}
	if len(m) > maxCached {
		return map[string]cached[V]{}
	}
	return m
}
