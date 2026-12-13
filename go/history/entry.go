// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"errors"
	"math"
	"regexp"
	"sort"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/history/norm"
)

// ---------------------------------------------------------------- caminho (§1.1)

// NormalizePath devolve o caminho com identificadores apagados e os nomes dos parâmetros da query, nunca valores
// (BK-DH02). Idempotente. Fica em go/history/norm para o gate usar sem depender da história.
func NormalizePath(path string, names []string) string { return norm.Path(path, names) }

// SplitNormalized separa a saída de NormalizePath em caminho e nomes.
func SplitNormalized(s string) (string, []string) { return norm.Split(s) }

// QueryNames devolve os nomes dos parâmetros de uma query crua (sem valores).
func QueryNames(rawQuery string) []string { return norm.QueryNames(rawQuery) }

// ---------------------------------------------------------------- faixas (§1.2)

// Band é a faixa de tamanho; "" para desconhecido.
func Band(n int64) string {
	switch {
	case n < 0:
		return ""
	case n == 0:
		return "0"
	case n < 1024:
		return "<1K"
	case n < 10240:
		return "<10K"
	case n < 102400:
		return "<100K"
	case n < 1048576:
		return "<1M"
	}
	return ">=1M"
}

// ---------------------------------------------------------------- entrada (§1)

// Entry é uma linha da linha do tempo. Strings vazias e números desconhecidos ficam fora da linha.
type Entry struct {
	At                             time.Time
	Method, Route, Path            string
	Status                         int // 0 = desconhecido
	Decision, Reason, Mode         string
	FlowLevel, FlowReason          string
	WAFRules, WAFMode              string
	WAFSeen, WAFBlock, Divert      bool
	LatencyMS                      int // -1 = desconhecido
	ReqSize, RespSize              string
	Dev, Cert, DKey, Acct, IP, Ses string
	DLSeq                          int64
	DLHash, SPrev                  string
	Seq                            uint64 // da trilha, depois de gravada
	Hash                           string // da trilha, depois de gravada
}

// TimeLayout é o formato de at.
const TimeLayout = "2006-01-02T15:04:05.000Z"

// Subject é o sujeito principal: o primeiro presente entre dev, cert, dkey e ip (§4).
func (e *Entry) Subject() string {
	for _, s := range []string{e.Dev, e.Cert, e.DKey, e.IP} {
		if s != "" {
			return s
		}
	}
	return ""
}

// Subjects são todos os pseudônimos da entrada, para a consulta.
func (e *Entry) Subjects() []string {
	var out []string
	for _, s := range []string{e.Dev, e.Cert, e.DKey, e.Acct, e.IP, e.Ses} {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Triggers são os gatilhos da entrada (BK-DH12), na ordem flow_high, waf_block, divert.
func (e *Entry) Triggers() []string {
	var out []string
	if e.FlowLevel == "high" {
		out = append(out, "flow_high")
	}
	if e.WAFBlock && e.WAFMode != "monitor" { // modo desconhecido não vale como monitor
		out = append(out, "waf_block")
	}
	if e.Divert {
		out = append(out, "divert")
	}
	return out
}

// Fields são os campos na ordem da linha (§1), sem os vazios; sprev sempre vai.
func (e *Entry) Fields() []audit.Field {
	var f []audit.Field
	s := func(k, v string) {
		if v != "" {
			f = append(f, audit.Field{K: k, V: v})
		}
	}
	s("at", e.At.UTC().Format(TimeLayout))
	s("method", e.Method)
	s("route", e.Route)
	s("path", e.Path)
	if e.Status > 0 {
		f = append(f, audit.Field{K: "status", V: e.Status})
	}
	s("decision", e.Decision)
	s("reason", e.Reason)
	s("mode", e.Mode)
	s("flow_level", e.FlowLevel)
	s("flow_reason", e.FlowReason)
	s("waf_rules", e.WAFRules)
	s("waf_mode", e.WAFMode)
	if e.WAFSeen {
		f = append(f, audit.Field{K: "waf_block", V: e.WAFBlock})
	}
	if e.Divert {
		f = append(f, audit.Field{K: "divert", V: true})
	}
	if e.LatencyMS >= 0 {
		f = append(f, audit.Field{K: "latency_ms", V: e.LatencyMS})
	}
	s("req_size", e.ReqSize)
	s("resp_size", e.RespSize)
	s("dev", e.Dev)
	s("cert", e.Cert)
	s("dkey", e.DKey)
	s("acct", e.Acct)
	s("ip", e.IP)
	s("ses", e.Ses)
	if e.DLSeq > 0 {
		f = append(f, audit.Field{K: "dl_seq", V: e.DLSeq})
	}
	s("dl_hash", e.DLHash)
	f = append(f, audit.Field{K: "sprev", V: e.SPrev})
	return f
}

// Map é Fields como mapa, para ValidateFields.
func (e *Entry) Map() map[string]any {
	m := map[string]any{}
	for _, f := range e.Fields() {
		m[f.K] = f.V
	}
	return m
}

var (
	atRe       = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`)
	methodRe   = regexp.MustCompile(`^[A-Z]{1,16}$`)
	routeRe    = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	reasonRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}\.[A-Za-z0-9_]{1,64}$`)
	modeRe     = regexp.MustCompile(`^[a-z][a-z-]{0,15}$`)
	rulesRe    = regexp.MustCompile(`^[0-9]{1,9}(,[0-9]{1,9}){0,15}$`)
	hashRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	decisions  = map[string]bool{"allow": true, "monitor-allow": true, "deny": true, "challenge": true, "respond": true}
	flowLevels = map[string]bool{"low": true, "medium": true, "high": true}
	wafModes   = map[string]bool{"monitor": true, "enforce": true}
	bands      = map[string]bool{"0": true, "<1K": true, "<10K": true, "<100K": true, "<1M": true, ">=1M": true}
)

type fieldRule struct {
	k  string
	ok func(any) bool
}

func str(re *regexp.Regexp) func(any) bool {
	return func(v any) bool { s, ok := v.(string); return ok && re.MatchString(s) }
}

func oneOf(set map[string]bool) func(any) bool {
	return func(v any) bool { s, ok := v.(string); return ok && set[s] }
}

func isBool(v any) bool { _, ok := v.(bool); return ok }

func intIn(lo, hi int64) func(any) bool {
	return func(v any) bool {
		n, ok := asInt(v)
		return ok && n >= lo && n <= hi
	}
}

func asInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case uint64:
		if x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case float64:
		if x != math.Trunc(x) || x < math.MinInt64 || x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	}
	return 0, false
}

func normalized(v any) bool {
	s, ok := v.(string)
	if !ok || s == "" {
		return false
	}
	p, names := SplitNormalized(s)
	return NormalizePath(p, names) == s
}

func pseudo(v any) bool { s, ok := v.(string); return ok && IsPseudonym(s) }

func timeOK(v any) bool {
	s, ok := v.(string)
	if !ok || !atRe.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}

func sprevOK(v any) bool { s, ok := v.(string); return ok && (s == "" || hashRe.MatchString(s)) }

// rules é a lista fechada de campos com a gramática de cada um (BK-DH01), na ordem da linha.
var rules = []fieldRule{
	{"at", timeOK}, {"method", str(methodRe)}, {"route", str(routeRe)}, {"path", normalized}, {"status", intIn(100, 599)},
	{"decision", oneOf(decisions)}, {"reason", str(reasonRe)}, {"mode", str(modeRe)}, {"flow_level", oneOf(flowLevels)},
	{"flow_reason", str(reasonRe)}, {"waf_rules", str(rulesRe)}, {"waf_mode", oneOf(wafModes)}, {"waf_block", isBool},
	{"divert", isBool}, {"latency_ms", intIn(0, 600000)}, {"req_size", oneOf(bands)}, {"resp_size", oneOf(bands)},
	{"dev", pseudo}, {"cert", pseudo}, {"dkey", pseudo}, {"acct", pseudo}, {"ip", pseudo}, {"ses", pseudo},
	{"dl_seq", intIn(1, math.MaxInt64)}, {"dl_hash", str(hashRe)}, {"sprev", sprevOK},
}

var known = func() map[string]bool {
	m := map[string]bool{}
	for _, r := range rules {
		m[r.k] = true
	}
	return m
}()

// ValidateFields confere uma entrada contra a lista fechada (BK-DH01, BK-DH02). O erro é o motivo:
// unknown_field:<k>, missing:at, missing:subject ou bad_value:<k>.
func ValidateFields(m map[string]any) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !known[k] {
			return errors.New("unknown_field:" + k)
		}
	}
	if _, ok := m["at"]; !ok {
		return errors.New("missing:at")
	}
	subject := false
	for _, k := range []string{"dev", "cert", "dkey", "ip"} {
		_, has := m[k]
		subject = subject || has
	}
	if !subject {
		return errors.New("missing:subject")
	}
	for _, r := range rules {
		if v, ok := m[r.k]; ok && !r.ok(v) {
			return errors.New("bad_value:" + r.k)
		}
	}
	return nil
}

// ---------------------------------------------------------------- retenção (BK-DH08, BK-DH15)

// RetentionMax é a retenção máxima da linha do tempo.
const RetentionMax = 24 * time.Hour

// SegmentMaxAge é a idade em que um segmento fecha; com o expurgo a cada minuto, nenhuma linha chega a 24 h.
const SegmentMaxAge = 30 * time.Minute

// segmentSlack é o que se desconta da retenção ao remover segmentos fechados: a idade máxima do segmento mais o
// intervalo do expurgo.
const segmentSlack = SegmentMaxAge + time.Minute

// Expired diz se uma entrada de hora at já saiu da memória.
func Expired(at, now time.Time, retention time.Duration) bool { return now.Sub(at) >= retention }

// SegmentExpired diz se um segmento fechado cuja última linha é de last sai do disco.
func SegmentExpired(last, now time.Time, retention time.Duration) bool {
	return last.Before(now.Add(-(retention - segmentSlack)))
}

// HoldExpired diz se um pacote congelado já pode sair (só depois do hold_until).
func HoldExpired(holdUntil, now time.Time) bool { return !now.Before(holdUntil) }
