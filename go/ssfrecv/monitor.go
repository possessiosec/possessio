// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ssfrecv

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Alarmes do monitor do stream (BK-RV13, BK-RV14, ST-899).
const (
	AlarmSilence      = "silence"      // nenhum SET aceito há mais que o limite
	AlarmVerification = "verification" // o transmissor não respondeu ao pedido de verificação no intervalo
)

// Monitor percebe o stream parado. Silêncio: nenhum SET aceito por Silence. Verificação: a cada Interval pede ao
// transmissor um evento ssf/verification com um state novo; se o state não volta até o pedido seguinte, alarma.
// Alarm é chamado só na troca de estado (on=true ao abrir, false ao fechar), nunca a cada volta.
type Monitor struct {
	Clock    server.Clock
	Silence  time.Duration
	Interval time.Duration // 0 = sem verificação
	Request  func(state string) error
	Alarm    func(kind string, on bool, detail string)

	mu      sync.Mutex
	started time.Time
	last    time.Time
	state   string // state pedido e ainda não visto
	asked   time.Time
	failed  bool
	open    map[string]bool
}

// Seen registra um SET processado sem erro. SET repetido (mesmo jti) não conta: quem repete um SET capturado não
// pode manter o stream com cara de vivo e esconder o silêncio do transmissor (ST-899).
func (m *Monitor) Seen(o Outcome) {
	if o.Duplicate {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.last = m.Clock()
	if o.State != "" && o.State == m.state {
		m.state = ""
	}
}

// Tick confere silêncio e verificação; chamado pelo Run.
func (m *Monitor) Tick() {
	now := m.Clock()
	m.mu.Lock()
	if m.started.IsZero() {
		m.started = now
	}
	since := m.last
	if since.IsZero() {
		since = m.started
	}
	silent := m.Silence > 0 && now.Sub(since) > m.Silence
	echoed := m.Interval > 0 && !m.asked.IsZero() && m.state == "" && !m.failed
	due := m.Interval > 0 && (m.asked.IsZero() || now.Sub(m.asked) >= m.Interval)
	missed := due && m.state != ""
	m.mu.Unlock()
	m.set(AlarmSilence, silent, "no SET accepted for "+now.Sub(since).Round(time.Second).String())
	if echoed {
		m.set(AlarmVerification, false, "state echoed")
	}
	if !due {
		return
	}
	if missed {
		m.set(AlarmVerification, true, "state not echoed within interval")
	}
	state := newState()
	err := m.Request(state)
	m.mu.Lock()
	m.asked = now
	m.failed = err != nil
	m.state = ""
	if err == nil {
		m.state = state
	}
	m.mu.Unlock()
	if err != nil {
		m.set(AlarmVerification, true, "verification request failed: "+err.Error())
	}
}

func (m *Monitor) set(kind string, on bool, detail string) {
	m.mu.Lock()
	if m.open == nil {
		m.open = map[string]bool{}
	}
	changed := m.open[kind] != on
	m.open[kind] = on
	m.mu.Unlock()
	if changed && m.Alarm != nil {
		m.Alarm(kind, on, detail)
	}
}

// Run confere a cada every até o contexto acabar.
func (m *Monitor) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		m.Tick()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func newState() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand não falha em Go 1.24+
	return base64.RawURLEncoding.EncodeToString(b)
}

// VerificationRequester faz o POST do SSF 1.0 §8.1.4.2: {"stream_id","state"} com o bearer do receptor; 204 é aceito.
func VerificationRequester(endpoint, streamID string, token func() (string, error), c *http.Client) func(string) error {
	return func(state string) error {
		tok, err := token()
		if err != nil {
			return err
		}
		body := `{"stream_id":` + server.Quote(streamID) + `,"state":` + server.Quote(state) + `}`
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("content-type", "application/json")
		req.Header.Set("authorization", "Bearer "+tok)
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
			return errors.New("transmitter answered " + resp.Status)
		}
		return nil
	}
}
