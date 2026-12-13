// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package telemetry é o evento único da suíte e o barramento que o leva aos destinos (telemetry.md, BK-T10..T33):
// esquema possessio.telemetry/1, lista de permissão por tipo, pseudônimos HMAC por tenant e uma fila que nunca
// bloqueia quem emite. Só biblioteca padrão.
package telemetry

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Severity é a escala do RFC 5424: 0 emergency a 7 debug.
type Severity int8

const (
	Emergency Severity = iota
	Alert
	Critical
	Error
	Warning
	Notice
	Info
	Debug
)

var sevNames = [...]string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}

func (s Severity) String() string {
	if s >= 0 && int(s) < len(sevNames) {
		return sevNames[s]
	}
	return "info"
}

// ParseSeverity lê o nome.
func ParseSeverity(name string) (Severity, bool) {
	for i, n := range sevNames {
		if n == name {
			return Severity(i), true
		}
	}
	return Info, false
}

// Raw é o que uma fonte entrega. Nada aqui é confiável: o Sanitizer decide o que sai.
type Raw struct {
	Source, Type, Outcome, Reason, Component, Host string
	Level                                          string // nome da severidade; vazio = padrão do tipo
	At                                             time.Time
	Attrs                                          map[string]any // string, int, int64, uint64, bool
	ID                                             string         // reaproveitado quando a fonte já tem um (reenvio)
}

// Event é o evento limpo, pronto para sair (BK-T10).
type Event struct {
	ID, Tenant, Source, Type   string
	TS                         time.Time
	Severity                   Severity
	Outcome, Reason, Component string
	Host                       string
	Attrs                      map[string]any // string, int64 ou bool
}

// TSString é o carimbo do esquema: RFC 3339, UTC, milissegundos.
func (e Event) TSString() string { return e.TS.UTC().Format("2006-01-02T15:04:05.000Z") }

// Audit diz se o evento é da classe auditoria (BK-T40).
func (e Event) Audit() bool {
	if s, ok := Catalog[e.Type]; ok {
		return s.Audit
	}
	return false
}

// AttrKeys devolve as chaves em ordem.
func (e Event) AttrKeys() []string {
	ks := make([]string, 0, len(e.Attrs))
	for k := range e.Attrs {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// AttrString formata um atributo como texto.
func AttrString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

// JSON é o evento no esquema possessio.telemetry/1, membros em ordem fixa e atributos ordenados, numa linha.
func (e Event) JSON() []byte {
	var b strings.Builder
	b.WriteString(`{"v":1,"id":`)
	b.WriteString(server.Quote(e.ID))
	str := func(k, v string) {
		if v == "" {
			return
		}
		b.WriteString(`,"` + k + `":`)
		b.WriteString(server.Quote(v))
	}
	str("ts", e.TSString())
	str("tenant", e.Tenant)
	str("source", e.Source)
	str("type", e.Type)
	str("severity", e.Severity.String())
	str("outcome", e.Outcome)
	str("reason", e.Reason)
	str("component", e.Component)
	str("host", e.Host)
	if len(e.Attrs) > 0 {
		b.WriteString(`,"attrs":{`)
		for i, k := range e.AttrKeys() {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(server.Quote(k))
			b.WriteByte(':')
			switch v := e.Attrs[k].(type) {
			case string:
				b.WriteString(server.Quote(v))
			default:
				b.WriteString(AttrString(v))
			}
		}
		b.WriteByte('}')
	}
	b.WriteByte('}')
	return []byte(b.String())
}
