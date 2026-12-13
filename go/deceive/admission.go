// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package deceive

import (
	"errors"
	"time"
)

// Admissão na jaula (S-0036, BK-Z70..Z75): o meio-termo com teto, decidido pelo mantenedor. Mandar todo atacante
// para a zona de engano gasta recurso com ruído que não ensina nada e expõe a jaula a muita gente; bloquear todos
// joga fora o que o engano rende. Então:
//
//   - ruído barato (varredura de caminhos sozinha, origem de má reputação) é bloqueado, nunca desviado;
//   - a jaula fica para o ataque dirigido à aplicação (assinatura inválida repetida, replay, certificado, token de
//     outro aparelho) e para quem usou uma isca;
//   - a jaula tem lotação: passou do teto de sessões presas ao mesmo tempo, o próximo é bloqueado;
//   - quem parou de ensinar (a zona não vê nada novo dele há um tempo) é expulso e vira bloqueio por um tempo;
//   - cada sessão desviada tem o próprio id aleatório, que é a semente do mundo dela: atacantes que trocam anotações
//     não descrevem a mesma jaula.

// Block é a ação em que o gate recusa a requisição, venha ela como vier (ruído, jaula cheia, expulso da jaula).
const Block Action = FastRefuse + 1

// AdmissionPolicy são os parâmetros da admissão; tudo é configuração.
type AdmissionPolicy struct {
	MaxCaged    int                      // sessões presas ao mesmo tempo, todas as rotas; 0 = sem teto além da capacidade
	BlockFor    time.Duration            // quanto tempo dura o bloqueio de ruído e de expulsão
	ScanIsNoise bool                     // varredura de caminhos sozinha vira bloqueio, não desvio
	BadSource   func(source string) bool // reputação (lista da borda); nil = sem consulta
	MaxBlocked  int                      // origens bloqueadas lembradas
}

// DefaultAdmissionPolicy — 200 sessões presas, bloqueio de 1 h, varredura é ruído.
func DefaultAdmissionPolicy() AdmissionPolicy {
	return AdmissionPolicy{MaxCaged: 200, BlockFor: time.Hour, ScanIsNoise: true, MaxBlocked: 100_000}
}

// Validate confere a política.
func (p AdmissionPolicy) Validate() error {
	if p.MaxCaged < 0 || p.BlockFor <= 0 || p.MaxBlocked < 1 {
		return errors.New("admission: MaxCaged >= 0, BlockFor > 0 and MaxBlocked >= 1")
	}
	return nil
}

// ExpelReason é por que a zona expulsou uma sessão.
type ExpelReason string

const (
	// ExpelStale: a sessão só repete o que a zona já viu dela.
	ExpelStale ExpelReason = "stale"
	// ExpelFull: a zona passou do teto de CPU ou de sessões vivas.
	ExpelFull ExpelReason = "full"
)

// SetAdmission liga a política de admissão. Sem ela, o Diversion se comporta como antes (todo sinal de alta
// confiança vai para a jaula enquanto houver capacidade). Política inválida entra em pânico.
func (d *Diversion) SetAdmission(p AdmissionPolicy) {
	if err := p.Validate(); err != nil {
		panic("deceive: " + err.Error())
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.admission = &p
	if d.blocked == nil {
		d.blocked = map[string]time.Time{}
	}
}

// Expel tira a sessão da jaula e bloqueia a origem por BlockFor (BK-Z74). Chamado pelo implantador quando a zona
// avisa que a sessão parou de ensinar ou que a zona lotou. Sessão desconhecida não faz nada.
func (d *Diversion) Expel(session string, reason ExpelReason) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, s := range d.sticky {
		if s.id == session {
			delete(d.sticky, k)
			d.blockLocked(s.source)
			d.expelled[string(reason)]++
			return true
		}
	}
	return false
}

// Expelled conta as expulsões pelo motivo.
func (d *Diversion) Expelled(reason ExpelReason) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.expelled[string(reason)]
}

// Blocked conta os bloqueios da admissão pelo motivo ("noise", "reputation", "full").
func (d *Diversion) Blocked(reason string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.blockedBy[reason]
}

func (d *Diversion) blockLocked(source string) {
	if d.admission == nil {
		return
	}
	if len(d.blocked) >= d.admission.MaxBlocked {
		now := d.clock.Now()
		for k, until := range d.blocked {
			if !now.Before(until) {
				delete(d.blocked, k)
			}
		}
		if len(d.blocked) >= d.admission.MaxBlocked {
			clear(d.blocked) // teto de memória: esquecer é melhor do que crescer sem fim
		}
	}
	d.blocked[source] = d.clock.Now().Add(d.admission.BlockFor)
}

func (d *Diversion) isBlockedLocked(source string, now time.Time) bool {
	until, ok := d.blocked[source]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(d.blocked, source)
		return false
	}
	return true
}

func (d *Diversion) cagedLocked(now time.Time) int {
	n := 0
	for k, s := range d.sticky {
		if now.Before(s.until) {
			n++
		} else {
			delete(d.sticky, k)
		}
	}
	return n
}

// admit é a admissão de um sinal novo (sem sessão na jaula). Devolve Divert, ou Block com o motivo.
func (d *Diversion) admitLocked(e GateEvent, now time.Time) (Action, string) {
	p := d.admission
	if p == nil {
		return Divert, ""
	}
	if p.ScanIsNoise && e.Outcome == UnknownRoute {
		return Block, "noise"
	}
	if p.BadSource != nil && e.Outcome != CanaryUsed && safeBad(p.BadSource, e.Source) {
		return Block, "reputation"
	}
	if p.MaxCaged > 0 && d.cagedLocked(now) >= p.MaxCaged {
		return Block, "full"
	}
	return Divert, ""
}

func safeBad(f func(string) bool, source string) (bad bool) {
	defer func() {
		if recover() != nil {
			bad = false
		}
	}()
	return f(source)
}
