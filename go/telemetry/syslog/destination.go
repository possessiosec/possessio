// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package syslog exporta eventos para o SIEM (telemetry.md §7, BK-T50..T55): mensagens RFC 5424 com corpo JSON,
// CEF ou LEEF 2.0, por TLS (RFC 5425, padrão), TCP com contagem de octetos (RFC 6587) ou UDP (RFC 5426), com fila e
// spool por destino. Só biblioteca padrão.
package syslog

import (
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/secretref"
)

// Destination é um destino SIEM configurado no painel (BK-T60). Segredos só por referência (BK-T62).
type Destination struct {
	ID             string   `json:"id"`
	Name           string   `json:"name,omitempty"`
	Enabled        bool     `json:"enabled"`
	Transport      string   `json:"transport"` // tls (padrão), tcp, udp
	Host           string   `json:"host"`
	Port           int      `json:"port"`
	ServerName     string   `json:"server_name,omitempty"`
	CARef          string   `json:"ca_ref,omitempty"`
	ClientCertRef  string   `json:"client_cert_ref,omitempty"`
	ClientKeyRef   string   `json:"client_key_ref,omitempty"`
	AllowPlaintext bool     `json:"allow_plaintext,omitempty"`
	Format         string   `json:"format"` // json (padrão), cef, leef, ocsf
	Facility       int      `json:"facility"`
	PEN            int      `json:"pen"`
	BOM            bool     `json:"bom,omitempty"`
	Hostname       string   `json:"hostname,omitempty"`
	MinSeverity    string   `json:"min_severity,omitempty"`
	Sources        []string `json:"sources,omitempty"`
	Types          []string `json:"types,omitempty"`
	MaxMessage     int      `json:"max_message,omitempty"`
	QueueSize      int      `json:"queue_size,omitempty"`
	SpoolBytes     int64    `json:"spool_bytes,omitempty"`
}

// Padrões de telemetry.md §7.
const (
	DefaultFacility  = 20 // local4
	DefaultPEN       = 32473
	DefaultUDPMax    = 2048
	DefaultStreamMax = 64 << 10
	DefaultQueue     = 10000
	MaxQueue         = 1_000_000 // teto da fila em memória de um destino (queue_size)
	DefaultSpool     = 256 << 20
	MaxDestinations  = 16
)

// Defaults preenche zeros (exceto Facility zero explícito, que é kern e não faz sentido para a suíte).
func (d *Destination) Defaults() {
	if d.Transport == "" {
		d.Transport = "tls"
	}
	if d.Format == "" {
		d.Format = "json"
	}
	if d.Facility == 0 {
		d.Facility = DefaultFacility
	}
	if d.PEN == 0 {
		d.PEN = DefaultPEN
	}
	if d.MaxMessage == 0 {
		if d.Transport == "udp" {
			d.MaxMessage = DefaultUDPMax
		} else {
			d.MaxMessage = DefaultStreamMax
		}
	}
	if d.QueueSize == 0 {
		d.QueueSize = DefaultQueue
	}
	if d.SpoolBytes == 0 {
		d.SpoolBytes = DefaultSpool
	}
	if d.MinSeverity == "" {
		d.MinSeverity = "debug"
	}
}

// Problem é um erro de validação com código tipado (BK-T61); nunca traz o valor.
type Problem struct {
	Code  string `json:"code"`
	Field string `json:"field"`
}

var (
	idRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	hostRe    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^\[[0-9A-Fa-f:.]{2,45}\]$|^[0-9A-Fa-f:]{2,45}$`)
	nameRe    = regexp.MustCompile(`^[^\x00-\x1f\x7f]{0,80}$`)
	prefixRe  = regexp.MustCompile(`^[a-z]+(\.[a-z0-9_]{0,40})?$`)
	allSource = map[string]bool{"gate": true, "guard": true, "waf": true, "sensor": true, "fence": true, "deceive": true,
		"tetragon": true, "panel": true, "audit": true, "telemetry": true, "bundle": true}
)

// destSecret é o único começo de secret: que um destino pode usar (BK-T82): quem edita destinos pela console não
// alcança os segredos da própria telemetria (chave da trilha, do pseudônimo, do TLS), que moram no mesmo diretório.
const destSecret = "secret:siem-"

// Validate confere a configuração; lab libera referências file:.
func (d Destination) Validate(lab bool) []Problem {
	var ps []Problem
	add := func(code, field string) { ps = append(ps, Problem{code, field}) }
	if !idRe.MatchString(d.ID) {
		add("siem.ID", "id")
	}
	if !nameRe.MatchString(d.Name) {
		add("siem.NAME", "name")
	}
	switch d.Transport {
	case "tls":
	case "tcp", "udp":
		if !d.AllowPlaintext {
			add("siem.PLAINTEXT_NOT_ALLOWED", "transport")
		}
	default:
		add("siem.TRANSPORT", "transport")
	}
	if !hostRe.MatchString(d.Host) {
		add("siem.HOST", "host")
	}
	if d.ServerName != "" && !hostRe.MatchString(d.ServerName) {
		add("siem.SERVER_NAME", "server_name")
	}
	if d.Port < 1 || d.Port > 65535 {
		add("siem.PORT", "port")
	}
	switch d.Format {
	case "json", "cef", "leef", "ocsf":
	default:
		add("siem.FORMAT", "format")
	}
	if d.Facility < 0 || d.Facility > 23 {
		add("siem.FACILITY", "facility")
	}
	if d.PEN < 1 || d.PEN > 1<<31-1 {
		add("siem.PEN", "pen")
	}
	if strings.ContainsAny(d.Hostname, " \t\r\n") || len(d.Hostname) > 255 {
		add("siem.HOSTNAME", "hostname")
	}
	for f, ref := range map[string]string{"ca_ref": d.CARef, "client_cert_ref": d.ClientCertRef, "client_key_ref": d.ClientKeyRef} {
		if ref == "" {
			continue
		}
		if secretref.LooksInline(ref) {
			add("siem.INLINE_SECRET", f)
		} else if secretref.Check(ref, lab) != nil || (strings.HasPrefix(ref, "secret:") && !strings.HasPrefix(ref, destSecret)) {
			add("siem.SECRET_REF", f)
		}
	}
	if (d.ClientCertRef == "") != (d.ClientKeyRef == "") {
		add("siem.CLIENT_CERT", "client_cert_ref")
	}
	if d.Transport != "tls" && (d.CARef != "" || d.ClientCertRef != "") {
		add("siem.TLS_ONLY", "ca_ref")
	}
	if _, ok := telemetry.ParseSeverity(d.MinSeverity); !ok && d.MinSeverity != "" {
		add("siem.MIN_SEVERITY", "min_severity")
	}
	if len(d.Sources) > len(allSource) {
		add("siem.SOURCES", "sources")
	}
	for _, s := range d.Sources {
		if !allSource[s] {
			add("siem.SOURCES", "sources")
			break
		}
	}
	if len(d.Types) > 32 {
		add("siem.TYPES", "types")
	}
	for _, p := range d.Types {
		if !prefixRe.MatchString(strings.TrimSuffix(p, ".")) {
			add("siem.TYPES", "types")
			break
		}
	}
	if d.MaxMessage < 480 || d.MaxMessage > 1<<20 || (d.Transport == "udp" && d.MaxMessage > 65507) {
		add("siem.MAX_MESSAGE", "max_message")
	}
	if d.QueueSize < 1 || d.QueueSize > MaxQueue {
		add("siem.QUEUE_SIZE", "queue_size")
	}
	if d.SpoolBytes < 0 || d.SpoolBytes > 16<<30 {
		add("siem.SPOOL_BYTES", "spool_bytes")
	}
	return ps
}

// Alerts são os avisos permanentes do painel (BK-T65).
func (d Destination) Alerts() []string {
	if d.Transport == "tcp" || d.Transport == "udp" {
		return []string{"plaintext_transport"}
	}
	return nil
}

// TakesAudit diz se o destino recebe os eventos de auditoria (checkpoints).
func (d Destination) TakesAudit() bool {
	if !d.Enabled {
		return false
	}
	if len(d.Sources) == 0 {
		return true
	}
	for _, s := range d.Sources {
		if s == "audit" {
			return true
		}
	}
	return false
}

// Accepts aplica os filtros (BK-T54). Heartbeat vai a todo destino (BK-T33); deceive só onde nomeado (BK-T71).
func (d Destination) Accepts(e telemetry.Event) bool {
	if e.Type == "telemetry.heartbeat" {
		return true
	}
	if e.Type == "telemetry.test" { // só o destino testado (BK-T60)
		return e.Attrs["destination"] == d.ID
	}
	min, ok := telemetry.ParseSeverity(d.MinSeverity)
	if !ok {
		min = telemetry.Debug
	}
	if e.Severity > min {
		return false
	}
	if len(d.Sources) == 0 {
		if e.Source == "deceive" {
			return false
		}
	} else {
		found := false
		for _, s := range d.Sources {
			found = found || s == e.Source
		}
		if !found {
			return false
		}
	}
	if len(d.Types) > 0 {
		found := false
		for _, p := range d.Types {
			found = found || strings.HasPrefix(e.Type, p)
		}
		return found
	}
	return true
}

// Digest é o resumo da configuração, para a auditoria (BK-T63) e para saber se um destino mudou.
func (d Destination) Digest() string {
	srcs := append([]string(nil), d.Sources...)
	sort.Strings(srcs)
	typs := append([]string(nil), d.Types...)
	sort.Strings(typs)
	parts := []string{d.ID, d.Name, strconv.FormatBool(d.Enabled), d.Transport, d.Host, strconv.Itoa(d.Port), d.ServerName, d.CARef,
		d.ClientCertRef, d.ClientKeyRef, strconv.FormatBool(d.AllowPlaintext), d.Format, strconv.Itoa(d.Facility), strconv.Itoa(d.PEN),
		strconv.FormatBool(d.BOM), d.Hostname, d.MinSeverity, strings.Join(srcs, ","), strings.Join(typs, ","),
		strconv.Itoa(d.MaxMessage), strconv.Itoa(d.QueueSize), strconv.FormatInt(d.SpoolBytes, 10)}
	s := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return base64.RawURLEncoding.EncodeToString(s[:16])
}

// ChangedFields lista os nomes dos campos que diferem (para a auditoria, sem valores).
func ChangedFields(a, b Destination) []string {
	var out []string
	cmp := func(name string, x, y string) {
		if x != y {
			out = append(out, name)
		}
	}
	cmp("name", a.Name, b.Name)
	cmp("enabled", strconv.FormatBool(a.Enabled), strconv.FormatBool(b.Enabled))
	cmp("transport", a.Transport, b.Transport)
	cmp("host", a.Host, b.Host)
	cmp("port", strconv.Itoa(a.Port), strconv.Itoa(b.Port))
	cmp("server_name", a.ServerName, b.ServerName)
	cmp("ca_ref", a.CARef, b.CARef)
	cmp("client_cert_ref", a.ClientCertRef, b.ClientCertRef)
	cmp("client_key_ref", a.ClientKeyRef, b.ClientKeyRef)
	cmp("allow_plaintext", strconv.FormatBool(a.AllowPlaintext), strconv.FormatBool(b.AllowPlaintext))
	cmp("format", a.Format, b.Format)
	cmp("facility", strconv.Itoa(a.Facility), strconv.Itoa(b.Facility))
	cmp("pen", strconv.Itoa(a.PEN), strconv.Itoa(b.PEN))
	cmp("bom", strconv.FormatBool(a.BOM), strconv.FormatBool(b.BOM))
	cmp("hostname", a.Hostname, b.Hostname)
	cmp("min_severity", a.MinSeverity, b.MinSeverity)
	cmp("sources", strings.Join(a.Sources, ","), strings.Join(b.Sources, ","))
	cmp("types", strings.Join(a.Types, ","), strings.Join(b.Types, ","))
	cmp("max_message", strconv.Itoa(a.MaxMessage), strconv.Itoa(b.MaxMessage))
	cmp("queue_size", strconv.Itoa(a.QueueSize), strconv.Itoa(b.QueueSize))
	cmp("spool_bytes", strconv.FormatInt(a.SpoolBytes, 10), strconv.FormatInt(b.SpoolBytes, 10))
	return out
}
