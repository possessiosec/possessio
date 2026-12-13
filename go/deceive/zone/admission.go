// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"errors"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/deceive"
)

// ZoneAdmission é o lado da zona da admissão na jaula (BK-Z72..Z74): a lotação (sessões vivas e o nosso tempo de
// processamento por minuto) e a saída de quem parou de ensinar. A zona fecha a sessão e avisa o gate pelo expel,
// que o implantador liga a Diversion.Expel: dali em diante a origem é bloqueada por um tempo.
type ZoneAdmission struct {
	MaxLive          int           // sessões vivas na zona; a sessão nova além disso é recusada
	MaxWallPerMinute time.Duration // nosso tempo de tratamento por minuto; passou, a sessão nova é recusada
	StaleRequests    int           // pedidos seguidos sem nada novo...
	StaleAfter       time.Duration // ...e há pelo menos este tempo: a sessão sai
	MaxShapes        int           // formas de pedido lembradas por sessão
}

// DefaultZoneAdmission — 500 sessões vivas, 20 s de tratamento por minuto, 60 pedidos e 10 min sem nada novo.
func DefaultZoneAdmission() ZoneAdmission {
	return ZoneAdmission{MaxLive: 500, MaxWallPerMinute: 20 * time.Second, StaleRequests: 60, StaleAfter: 10 * time.Minute, MaxShapes: 512}
}

// Validate confere os limites.
func (a ZoneAdmission) Validate() error {
	if a.MaxLive < 1 || a.MaxWallPerMinute <= 0 || a.StaleRequests < 1 || a.StaleAfter <= 0 || a.MaxShapes < 1 {
		return errors.New("zone admission limits must be positive")
	}
	return nil
}

// SetAdmission liga a admissão; expel recebe a sessão expulsa e o motivo (em geral, Diversion.Expel). Falha ou pânico
// no expel nunca muda a resposta.
func (z *Zone) SetAdmission(a ZoneAdmission, expel func(session string, reason deceive.ExpelReason)) {
	if err := a.Validate(); err != nil {
		panic("zone: " + err.Error())
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	z.admit, z.expelFn = &a, expel
}

func (z *Zone) expel(session string, reason deceive.ExpelReason) {
	defer func() { _ = recover() }()
	if z.expelFn != nil {
		z.expelFn(session, reason)
	}
}

// full diz se a zona está lotada para uma sessão nova.
func (z *Zone) full(now time.Time) bool {
	z.mu.Lock()
	minute := now.Truncate(time.Minute)
	if !minute.Equal(z.wallMinute) {
		z.wallMinute, z.wallWindow = minute, 0
	}
	busy := z.wallWindow > z.admit.MaxWallPerMinute
	z.mu.Unlock()
	return busy || z.sessions.Size() >= z.admit.MaxLive
}

// Has diz se a sessão está viva.
func (st *SessionStore) Has(id string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	e, ok := st.byID[id]
	return ok && !st.expired(e.Value.(*SessionState), st.clock.Now())
}

// stale registra a forma do pedido e diz se a sessão parou de ensinar: StaleRequests pedidos seguidos e StaleAfter de
// tempo sem nenhuma forma nova (método, modelo do caminho e nomes dos parâmetros; valores ignorados).
func (s *SessionState) stale(shape string, now time.Time, a ZoneAdmission) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shapes == nil {
		s.shapes = map[string]struct{}{}
		s.lastNew = now
	}
	if _, seen := s.shapes[shape]; !seen && len(s.shapes) < a.MaxShapes {
		s.shapes[shape] = struct{}{}
		s.lastNew, s.sinceNew = now, 0
		return false
	}
	s.sinceNew++
	return s.sinceNew >= a.StaleRequests && now.Sub(s.lastNew) >= a.StaleAfter
}

// paramNames são os nomes dos parâmetros da query, em ordem, sem valores.
func paramNames(pathQuery string) string {
	_, q, ok := strings.Cut(pathQuery, "?")
	if !ok {
		return ""
	}
	var names []string
	for _, part := range strings.Split(q, "&") {
		k, _, _ := strings.Cut(part, "=")
		if k != "" && len(names) < 32 {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}
