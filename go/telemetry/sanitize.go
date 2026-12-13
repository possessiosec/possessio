// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package telemetry

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Drops conta o que foi descartado, por "quem/causa". Só cresce (BK-T31).
type Drops struct {
	m sync.Map // string -> *atomic.Uint64
}

// Add soma n à causa de quem.
func (d *Drops) Add(who, cause string, n uint64) {
	if d == nil || n == 0 {
		return
	}
	k := who + "/" + cause
	v, ok := d.m.Load(k)
	if !ok {
		v, _ = d.m.LoadOrStore(k, new(atomic.Uint64))
	}
	v.(*atomic.Uint64).Add(n)
}

// Snapshot copia os contadores.
func (d *Drops) Snapshot() map[string]uint64 {
	out := map[string]uint64{}
	if d == nil {
		return out
	}
	d.m.Range(func(k, v any) bool {
		out[k.(string)] = v.(*atomic.Uint64).Load()
		return true
	})
	return out
}

// Keys devolve as chaves em ordem.
func (d *Drops) Keys() []string {
	s := d.Snapshot()
	ks := make([]string, 0, len(s))
	for k := range s {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// MinKeyBytes é o tamanho mínimo da chave de pseudônimo.
const MinKeyBytes = 32

// Pseudonym é p1: + base64url dos 16 primeiros bytes de HMAC-SHA-256(key, "possessio-pseudo/1" 0 kind 0 value) (BK-T22).
func Pseudonym(key []byte, kind, value string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("possessio-pseudo/1\x00" + kind + "\x00" + value))
	return "p1:" + base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// Sanitizer aplica o catálogo: tipo, fonte, motivo, atributos, valores e pseudônimos.
type Sanitizer struct {
	tenant string
	key    []byte
	host   string
	drops  *Drops
	clock  func() time.Time
}

var (
	tenantRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hostRe      = regexp.MustCompile(`^[!-~]{1,255}$`)
	reasonRe    = regexp.MustCompile(`^[a-z][a-z0-9_]*\.[A-Za-z0-9_.-]{1,96}$`)
	componentRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
	outcomes    = map[string]bool{"allow": true, "deny": true, "monitor_allow": true, "challenge": true, "alert": true,
		"info": true, "change": true, "refused": true}
	// Heurística de segredo (BK-T21): segunda linha, a lista de permissão é a regra.
	secretRes = []*regexp.Regexp{
		regexp.MustCompile(`eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}`),
		regexp.MustCompile(`-----BEGIN`),
		regexp.MustCompile(`(?i)\b(bearer|dpop|basic|negotiate)\s+[A-Za-z0-9._~+/=-]{8,}`),
		regexp.MustCompile(`"d"\s*:`),
		regexp.MustCompile(`(?i)\b(cookie|set-cookie|authorization)\s*:`),
		// nome terminado em session/sessid/token/... (JSESSIONID, PHPSESSID, ASP.NET_SessionId, laravel_session,
		// csrftoken, CFTOKEN); sid só como palavra (connect.sid, sid=), para "consid=" não casar; SESS<hash> do Drupal.
		regexp.MustCompile(`(?i)(session|sessid|token|password|passwd|secret|api_key|apikey)(_?id)?=`),
		regexp.MustCompile(`(?i)(^|[^a-z0-9])sid=`),
		regexp.MustCompile(`(?i)\bs?sess[0-9a-f]{32}=`),
	}
	// candidatos a JWS/JWE compacto: segmentos base64url separados por ponto (BK-T21).
	compactRe = regexp.MustCompile(`[A-Za-z0-9_=-]+(\.[A-Za-z0-9_=-]*)+`)
)

// looksCompactJWS diz se algum segmento base64url seguido de pelo menos mais dois (JWS: cabeçalho.payload.assinatura,
// a assinatura pode ser vazia; JWE tem cinco) decodifica para um objeto JSON: a forma do JOSE compacto, com ou sem
// espaço depois da chave, que o prefixo eyJ sozinho não pega.
func looksCompactJWS(v string) bool {
	for _, tok := range compactRe.FindAllString(v, -1) {
		parts := strings.Split(tok, ".")
		for i := 0; i+2 < len(parts); i++ {
			if len(parts[i]) < 3 {
				continue
			}
			h, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[i], "="))
			if err != nil {
				continue
			}
			var obj map[string]any
			if json.Unmarshal(h, &obj) == nil && obj != nil {
				return true
			}
		}
	}
	return false
}

// NewSanitizer exige tenant válido e chave de pseudônimo de pelo menos 32 bytes (lida por referência do KMS ou Vault).
func NewSanitizer(tenant string, pseudoKey []byte, host string, d *Drops) (*Sanitizer, error) {
	if !tenantRe.MatchString(tenant) {
		return nil, errors.New("telemetry: invalid tenant")
	}
	if len(pseudoKey) < MinKeyBytes {
		return nil, errors.New("telemetry: pseudonym key shorter than 32 bytes")
	}
	if !hostRe.MatchString(host) {
		host = ""
	}
	return &Sanitizer{tenant: tenant, key: append([]byte(nil), pseudoKey...), host: host, drops: d, clock: time.Now}, nil
}

// Tenant devolve o tenant.
func (s *Sanitizer) Tenant() string { return s.tenant }

// Pseudonym pseudonimiza com a chave do tenant.
func (s *Sanitizer) Pseudonym(kind, value string) string { return Pseudonym(s.key, kind, value) }

// NewID devolve 128 bits aleatórios em base64url.
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// cleanString devolve a causa da recusa, ou "".
func cleanString(v string) string {
	if len(v) > 256 || !utf8.ValidString(v) {
		return "value"
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || r == 0xfeff {
			return "value"
		}
	}
	for _, re := range secretRes {
		if re.MatchString(v) {
			return "secret"
		}
	}
	if looksCompactJWS(v) {
		return "secret"
	}
	return ""
}

// Clean devolve o evento limpo; ok é falso quando o evento inteiro é recusado (tipo desconhecido ou de outra fonte).
func (s *Sanitizer) Clean(r Raw) (Event, bool) {
	who := r.Source
	if who == "" || len(who) > 32 || cleanString(who) != "" {
		who = "unknown"
	}
	spec, ok := Catalog[r.Type]
	if !ok || spec.Source != r.Source {
		s.drops.Add(who, "type", 1)
		return Event{}, false
	}
	e := Event{ID: r.ID, Tenant: s.tenant, Source: r.Source, Type: r.Type, TS: r.At, Severity: spec.Default,
		Outcome: r.Outcome, Reason: r.Reason, Component: r.Component, Host: s.host}
	if !idRe.MatchString(e.ID) {
		e.ID = NewID()
	}
	if e.TS.IsZero() {
		e.TS = s.clock()
	}
	if r.Level != "" {
		if sev, ok := ParseSeverity(r.Level); ok {
			e.Severity = sev
		} else {
			s.drops.Add(who, "level", 1)
		}
	}
	if !outcomes[e.Outcome] {
		if e.Outcome != "" {
			s.drops.Add(who, "outcome", 1)
		}
		e.Outcome = "info"
	}
	if !reasonRe.MatchString(e.Reason) {
		s.drops.Add(who, "reason", 1)
		e.Reason = "telemetry.UNKNOWN_REASON"
	}
	if e.Component != "" && !componentRe.MatchString(e.Component) {
		s.drops.Add(who, "component", 1)
		e.Component = ""
	}
	if r.Host != "" {
		if hostRe.MatchString(r.Host) {
			e.Host = r.Host
		} else {
			s.drops.Add(who, "host", 1)
		}
	}
	if len(r.Attrs) > 0 {
		e.Attrs = make(map[string]any, len(r.Attrs))
	}
	for k, v := range r.Attrs {
		kind, declared := spec.Attrs[k]
		if !declared {
			s.drops.Add(who, "field", 1)
			continue
		}
		if out, cause := s.value(kind, v); cause != "" {
			s.drops.Add(who, cause, 1)
		} else {
			e.Attrs[k] = out
		}
	}
	enrich(&e) // BK-T15
	return e, true
}

func (s *Sanitizer) value(kind Kind, v any) (any, string) {
	switch kind {
	case Int:
		switch x := v.(type) {
		case int:
			return int64(x), ""
		case int64:
			return x, ""
		case uint16:
			return int64(x), ""
		case uint64:
			if x > 1<<62 {
				return nil, "value"
			}
			return int64(x), ""
		}
		return nil, "value"
	case Bool:
		if b, ok := v.(bool); ok {
			return b, ""
		}
		return nil, "value"
	}
	str, ok := v.(string)
	if !ok {
		return nil, "value"
	}
	if c := cleanString(str); c != "" {
		return nil, c
	}
	switch kind {
	case Path:
		if !strings.HasPrefix(str, "/") || strings.ContainsAny(str, "?#") {
			return nil, "value"
		}
	case PseudoDevice, PseudoKey, PseudoCert, PseudoSubject, PseudoAddr:
		if str == "" {
			return nil, "value"
		}
		return s.Pseudonym(kind.pseudoKind(), str), ""
	}
	return str, ""
}

// LooksSecret aplica a heurística de segredo do BK-T21 a um texto qualquer (token JOSE, PEM, prefixo Bearer ou
// DPoP, JWK privada, cabeçalho de credencial, nome de cookie de sessão ou de senha). Usada fora da telemetria
// por quem precisa descartar, não mascarar, o que pode ser credencial (BK-V44).
func LooksSecret(v string) bool {
	for _, re := range secretRes {
		if re.MatchString(v) {
			return true
		}
	}
	return looksCompactJWS(v)
}
