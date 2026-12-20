// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"log"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"possessiosec.com/possessio/go/gate"
)

// maxReload é o intervalo máximo (e padrão) de releitura do possessio-gate.json (BK-X6).
const maxReload = 60 * time.Second

// reloadEvery lê POSSESSIO_GATE_RELOAD_SECONDS: inteiro entre 1 e 60; fora disso, 60.
func reloadEvery(lookup func(string) (string, bool)) time.Duration {
	v, _ := lookup("POSSESSIO_GATE_RELOAD_SECONDS")
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 || time.Duration(n)*time.Second > maxReload {
		return maxReload
	}
	return time.Duration(n) * time.Second
}

// eventLog é onde a recarga registra a auditoria (o log de decisão encadeado).
type eventLog interface{ Event(gate.Event) }

// reloader relê o arquivo de configuração e troca a configuração do gate em execução (BK-X6). Arquivo ilegível ou
// inválido nunca carrega: mantém o último válido e alarma. Cada troca de modo efetivo de rota vai para a auditoria
// com quem, quando, antes e depois. callers e edge.certificateHeader valem desde a partida (o adaptador os monta):
// mudar exige reiniciar, e o log avisa.
type reloader struct {
	path     string
	gate     *gate.Gate
	audit    eventLog
	clock    func() time.Time
	prod     bool
	deviceCA bool            // CA de aparelhos carregada na partida
	modules  map[string]bool // módulos montados na partida (browser-sig, reonboard): rotas que os exigem continuam válidas
	mu       sync.Mutex
	lastText string
}

func (r *reloader) logf(format string, args ...any) {
	log.Printf("possessio-gate: config: "+format, args...)
}

// reloadNow relê o arquivo; verdadeiro só quando uma configuração nova e válida entrou em vigor.
func (r *reloader) reloadNow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	raw, err := os.ReadFile(filepath.Clean(r.path)) // POSSESSIO_GATE_CONFIG, do operador
	if err != nil {
		r.logf("não consegui ler o arquivo; mantendo a última válida (%s)", logSafe(err.Error()))
		r.alarm("unreadable")
		return false
	}
	text := string(raw)
	if text == r.lastText {
		return false
	}
	now := r.clock()
	next, err := gate.ParseConfig(text, now, r.modules)
	if err == nil && r.prod && !r.deviceCA && next.HasMutualTLSRoute() {
		err = &gate.ConfigError{Code: "config.DEVICE_CA_MISSING", Msg: "rota dpop+device+mtls exige POSSESSIO_GATE_DEVICE_CA_FILE (BK-EX12)"}
	}
	before := r.gate.Config()
	if err == nil {
		err = r.gate.Reload(next)
	}
	if err != nil {
		r.logf("arquivo recusado, mantendo o último válido: %s", logSafe(err.Error()))
		r.alarm("invalid")
		r.lastText = text // não repete o mesmo alarme a cada ciclo; volta a tentar quando o arquivo mudar
		return false
	}
	r.lastText = text
	r.audit.Event(gate.Event{At: now, Kind: "config-reload", Fields: map[string]string{"from": before.Hash, "to": next.Hash}})
	for _, c := range gate.ModeChanges(before, next, now) {
		f := map[string]string{"route": c.Route, "from": c.From, "to": c.To, "changedBy": dash(c.ChangedBy), "owner": dash(c.Owner), "expiresAt": "-"}
		if !c.ExpiresAt.IsZero() {
			f["expiresAt"] = c.ExpiresAt.UTC().Format(time.RFC3339)
		}
		r.audit.Event(gate.Event{At: now, Kind: "config-mode", Fields: f})
		r.logf("rota %s: modo %s -> %s (changedBy %s)", logSafe(c.Route), c.From, c.To, logSafe(dash(c.ChangedBy)))
	}
	if !maps.Equal(before.Callers, next.Callers) || before.CertificateHeader != next.CertificateHeader || before.CertificateSource != next.CertificateSource {
		r.logf("callers, edge.certificateSource ou edge.certificateHeader mudaram; só valem depois de reiniciar o gate")
	}
	r.logf("nova configuração em vigor (%s)", next.Hash)
	return true
}

func (r *reloader) alarm(kind string) {
	r.audit.Event(gate.Event{At: r.clock(), Kind: "config-alarm", Fields: map[string]string{"alarm": kind}})
}

// alarms registra os prazos de modo relaxado que vencem em 7 dias ou 1 dia (BK-X4).
func (r *reloader) alarms() {
	now := r.clock()
	for route, a := range r.gate.Config().ModeAlarms(now) {
		r.audit.Event(gate.Event{At: now, Kind: "mode-alarm", Fields: map[string]string{"route": route, "alarm": a}})
		r.logf("alarme: rota %s %s", logSafe(route), a)
	}
}

// run relê a cada every e a cada SIGHUP, até ctx acabar.
func (r *reloader) run(ctx context.Context, every time.Duration) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	t := time.NewTicker(every)
	defer t.Stop()
	r.alarms()
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			r.reloadNow()
		case <-t.C:
			r.reloadNow()
			r.alarms()
		}
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
