// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"container/list"
	"io"
	"sync"
	"time"
)

// CapacityLimiter é o teto de conexões presas, no total e por origem (BK-V13, ST-56). Sem vaga, a zona recusa
// rápido; o tráfego real não passa por aqui e não sente nada. Implementa deceive.Capacity.
type CapacityLimiter struct {
	maxTotal, maxPerSource int

	mu        sync.Mutex
	perSource map[string]int
	total     int
}

// NewCapacityLimiter cria o teto; limites negativos entram em pânico.
func NewCapacityLimiter(maxTotal, maxPerSource int) *CapacityLimiter {
	if maxTotal < 0 || maxPerSource < 0 {
		panic("zone: limits must not be negative")
	}
	return &CapacityLimiter{maxTotal: maxTotal, maxPerSource: maxPerSource, perSource: map[string]int{}}
}

// HasRoom diz se cabe mais uma conexão da origem.
func (c *CapacityLimiter) HasRoom(source string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hasRoom(source)
}

func (c *CapacityLimiter) hasRoom(source string) bool {
	return c.total < c.maxTotal && c.perSource[source] < c.maxPerSource
}

// TryAcquire reserva uma vaga.
func (c *CapacityLimiter) TryAcquire(source string) (*Permit, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasRoom(source) {
		return nil, false
	}
	c.total++
	c.perSource[source]++
	return &Permit{c: c, source: source}, true
}

// Held é o total de vagas em uso.
func (c *CapacityLimiter) Held() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}

// Permit é uma vaga; fechar mais de uma vez não tem efeito.
type Permit struct {
	c      *CapacityLimiter
	source string
	closed bool
}

// Close devolve a vaga.
func (p *Permit) Close() {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	p.c.total--
	if p.c.perSource[p.source] <= 1 {
		delete(p.c.perSource, p.source)
	} else {
		p.c.perSource[p.source]--
	}
}

// SessionStore guarda as sessões vivas da zona (BK-V12): só em memória, com duração máxima, ociosidade e
// quantidade limitadas. Sessão vencida é destruída por inteiro; a próxima requisição com o mesmo id começa do zero.
type SessionStore struct {
	maxSession, idle time.Duration
	maxSessions      int
	clock            Clock

	mu      sync.Mutex
	lru     *list.List // da menos para a mais recente
	byID    map[string]*list.Element
	evicted []*SessionState
}

// NewSessionStore cria o depósito.
func NewSessionStore(maxSession, idle time.Duration, maxSessions int, clock Clock) *SessionStore {
	return &SessionStore{maxSession: maxSession, idle: idle, maxSessions: maxSessions, clock: clock,
		lru: list.New(), byID: map[string]*list.Element{}}
}

// Open devolve a sessão viva com esse id, ou uma nova.
func (st *SessionStore) Open(id, source string) *SessionState {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.clock.Now()
	if e, ok := st.byID[id]; ok {
		s := e.Value.(*SessionState)
		if !st.expired(s, now) {
			st.lru.MoveToBack(e)
			return s
		}
		st.remove(e)
	}
	s := NewSessionState(id, source, now)
	st.byID[id] = st.lru.PushBack(s)
	for st.lru.Len() > st.maxSessions {
		st.remove(st.lru.Front())
	}
	return s
}

// Sweep remove as sessões vencidas e devolve as destruídas desde a última chamada.
func (st *SessionStore) Sweep() []*SessionState {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.clock.Now()
	for e := st.lru.Front(); e != nil; {
		next := e.Next()
		if st.expired(e.Value.(*SessionState), now) {
			st.remove(e)
		}
		e = next
	}
	out := st.evicted
	st.evicted = nil
	return out
}

// Close destrói a sessão.
func (st *SessionStore) Close(id string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if e, ok := st.byID[id]; ok {
		st.remove(e)
	}
}

// Size é o número de sessões vivas.
func (st *SessionStore) Size() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.lru.Len()
}

func (st *SessionStore) remove(e *list.Element) {
	s := st.lru.Remove(e).(*SessionState)
	delete(st.byID, s.ID())
	st.evicted = append(st.evicted, s)
}

func (st *SessionStore) expired(s *SessionState, now time.Time) bool {
	return now.Sub(s.Start()) > st.maxSession || now.Sub(s.LastSeen()) > st.idle
}

// EdgeRouteTimeout é o tempo que a borda dá à resposta inteira da zona (rotas possessio_trap do apps.sh). Passado ele,
// o Envoy corta o corpo onde estiver, e um JSON pela metade denuncia a zona (BK-TRAP28).
const EdgeRouteTimeout = 120 * time.Second

const (
	dripMargin = 10 * time.Second // folga para a rede e para a imprecisão das esperas
	dripFloor  = 10 * time.Second // tempo mínimo de gotejamento, com qualquer espera inicial
)

// fitDrip devolve a taxa em que um corpo de size bytes termina dentro do tempo da rota, depois da espera inicial: a
// pedida, se já cabe, ou a menor que cabe. Sem gotejamento (rate <= 0) nada muda.
func fitDrip(rate, size int, latency time.Duration) int {
	if rate <= 0 {
		return rate
	}
	left := max(dripFloor, EdgeRouteTimeout-dripMargin-latency)
	secs := int(left / time.Second)
	return max(rate, (size+secs-1)/secs)
}

type flusher interface{ Flush() }

// Drip goteja o corpo (fase Slow): bytes por segundo, em pedaços pequenos, quase sem custo nosso. Com bps <= 0
// escreve tudo de uma vez.
func Drip(w io.Writer, body []byte, bps int, sleep func(time.Duration)) error {
	flush := func() {
		if f, ok := w.(flusher); ok {
			f.Flush()
		}
	}
	if bps <= 0 {
		_, err := w.Write(body)
		flush()
		return err
	}
	chunk := max(1, bps/4)
	for off := 0; off < len(body); off += chunk {
		n := min(chunk, len(body)-off)
		if _, err := w.Write(body[off : off+n]); err != nil {
			return err
		}
		flush()
		if off+n < len(body) {
			sleep(max(time.Millisecond, time.Duration(int64(n)*1000/int64(bps))*time.Millisecond))
		}
	}
	return nil
}
