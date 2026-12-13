// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"crypto/sha256"
	"sort"
	"sync"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

// Meter conta, por mês UTC, os aparelhos ativos e as aplicações protegidas a partir do log de decisão do gate
// (BK-LC20..LC25). É um gate.DecisionLog: recebe a decisão já tomada e não tem como mudá-la.
//
// Aparelho ativo: chave de aparelho conferida numa requisição que passou sem falha (allow, ou monitor-allow sem
// motivo). A chave é o thumbprint DPoP (jkt), senão o x5t#S256 do certificado conferido, senão o id do aparelho
// registrado. Aplicação protegida: a origem (https://host[:porta]) da rota dessa requisição.
type Meter struct {
	mu     sync.Mutex
	salt   string // lic do token, ou "unregistered"
	month  string
	hll    *HLL
	apps   map[string]bool
	origin func(routeID string) string
	clock  func() time.Time
	closed []Snapshot // meses encerrados ainda não enviados
}

// NewMeter começa o mês de clock(). origin resolve a origem da rota pela configuração em vigor; "" não conta app.
func NewMeter(salt string, origin func(string) string, clock func() time.Time) *Meter {
	if salt == "" {
		salt = "unregistered"
	}
	return &Meter{salt: salt, month: MonthOf(clock()), hll: NewHLL(), apps: map[string]bool{}, origin: origin, clock: clock}
}

// SetSalt troca o sal quando a licença muda de id. O mês corrente recomeça, para nenhum aparelho entrar com dois sais.
func (m *Meter) SetSalt(salt string) {
	if salt == "" {
		salt = "unregistered"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if salt == m.salt {
		return
	}
	m.closeLocked(m.clock())
	m.salt = salt
}

// deviceKey é a identidade contada; "" quando a decisão não conta.
func deviceKey(r gate.DecisionRecord) string {
	if r.Reason != "" || (r.Decision != "allow" && r.Decision != "monitor-allow") {
		return ""
	}
	switch {
	case r.JKT != "":
		return "jkt:" + r.JKT
	case r.X5t != "":
		return "x5t:" + r.X5t
	case r.DeviceID != "":
		return "device:" + r.DeviceID
	}
	return ""
}

// Record conta uma decisão. Nunca bloqueia a requisição por mais que um lock curto e um SHA-256.
func (m *Meter) Record(r gate.DecisionRecord) {
	k := deviceKey(r)
	if k == "" {
		return
	}
	origin := ""
	if m.origin != nil {
		origin = m.origin(r.Route)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if mo := MonthOf(r.At); mo != m.month {
		if mo < m.month { // registro atrasado do mês já fechado: não reabre
			return
		}
		m.closeLocked(r.At)
	}
	// sal por licença e por mês: o mesmo aparelho não liga um mês ao outro nem uma licença à outra (BK-LC24)
	m.hll.AddDigest(sha256.Sum256([]byte("possessio-meter/v1\x00" + m.salt + "\x00" + m.month + "\x00" + k)))
	if origin != "" && len(m.apps) < 4096 {
		m.apps[origin] = true
	}
}

func (m *Meter) closeLocked(now time.Time) {
	m.closed = append(m.closed, m.snapshotLocked())
	if len(m.closed) > 12 {
		m.closed = m.closed[len(m.closed)-12:]
	}
	m.month, m.hll, m.apps = MonthOf(now), NewHLL(), map[string]bool{}
}

// Snapshot é o uso de um mês.
type Snapshot struct {
	Salt, Month string
	Registers   []byte
	Apps        []string // origens, ordenadas
}

// Usage resume o snapshot.
func (s Snapshot) Usage() Usage {
	h, err := HLLFromBytes(s.Registers)
	if err != nil {
		return Usage{Month: s.Month, Apps: int64(len(s.Apps))}
	}
	return Usage{Month: s.Month, Devices: h.Estimate(), Apps: int64(len(s.Apps))}
}

func (m *Meter) snapshotLocked() Snapshot {
	apps := make([]string, 0, len(m.apps))
	for a := range m.apps {
		apps = append(apps, a)
	}
	sort.Strings(apps)
	return Snapshot{Salt: m.salt, Month: m.month, Registers: m.hll.Bytes(), Apps: apps}
}

// Current é o mês corrente, virando o mês se o relógio já passou.
func (m *Meter) Current() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now := m.clock(); MonthOf(now) > m.month {
		m.closeLocked(now)
	}
	return m.snapshotLocked()
}

// TakeClosed devolve e esquece os meses encerrados.
func (m *Meter) TakeClosed() []Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.closed
	m.closed = nil
	return c
}

// Restore junta um estado gravado do mesmo sal e mês (reinício do gate). Outro sal ou mês é ignorado.
func (m *Meter) Restore(s Snapshot) bool {
	h, err := HLLFromBytes(s.Registers)
	if err != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.Salt != m.salt || s.Month != m.month {
		return false
	}
	m.hll.Merge(h)
	for _, a := range s.Apps {
		if len(m.apps) < 4096 {
			m.apps[a] = true
		}
	}
	return true
}

// AppID é o identificador opaco de uma aplicação no relatório: a origem não sai do gate em claro (BK-LC25).
func AppID(salt, origin string) string {
	return server.Sha256B64("possessio-app/v1\x00" + salt + "\x00" + origin)
}
