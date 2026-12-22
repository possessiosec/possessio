// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/history/norm"
	"possessiosec.com/possessio/go/jsonstrict"
)

// MaxLine é a maior linha de fonte aceita (BK-DH10).
const MaxLine = 64 << 10

// ErrLine é o erro de qualquer linha recusada; nunca traz a linha.
var ErrLine = errors.New("history: line refused")

var ridRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func parseLine(line string) (map[string]any, error) {
	if len(line) > MaxLine {
		return nil, ErrLine
	}
	m, err := jsonstrict.ParseObject(strings.TrimRight(line, "\r\n"))
	if err != nil {
		return nil, ErrLine
	}
	return m, nil
}

func sv(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func iv(m map[string]any, k string) (int64, bool) { n, ok := m[k].(int64); return n, ok }

// optInt lê um inteiro opcional: ausente ou null não é erro; presente fora do tipo ou da faixa é.
func optInt(m map[string]any, k string, lo, hi int64) (int64, bool, error) {
	v, present := m[k]
	if !present || v == nil {
		return 0, false, nil
	}
	n, ok := v.(int64)
	if !ok || n < lo || n > hi {
		return 0, false, ErrLine
	}
	return n, true, nil
}

// strFields confere que cada campo presente é texto: um número ou lista no lugar de texto nunca vira "".
func strFields(m map[string]any, keys ...string) error {
	for _, k := range keys {
		if v, present := m[k]; present {
			if _, ok := v.(string); !ok {
				return ErrLine
			}
		}
	}
	return nil
}

// utcTime lê a hora como o gate escreve (RFC 3339 em UTC, com Z); outro fuso é outra gramática.
func utcTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() || !strings.HasSuffix(s, "Z") {
		return time.Time{}, ErrLine
	}
	return t, nil
}

// Decision é o que a história usa de uma linha do log de decisão do gate.
type Decision struct {
	Seq                                 int64
	Hash                                string
	At                                  time.Time
	RID, Method, Route, Mode, Decision  string
	Reason, JKT, DeviceID, X5t, SubHash string
	FlowLevel, FlowReason               string
	Status                              int
	Event                               bool // linha de evento (cpsync): entra na cadeia, não na história
	DroppedBefore                       int64
	Blanked                             int // método ou rota fora da forma da entrada, deixados vazios
}

// DecisionReader lê o log de decisão e confere a cadeia durante a leitura (BK-DH06), como ingest.GateLog. Sem
// Genesis, a primeira linha dá o ponto de partida.
type DecisionReader struct {
	Genesis string
	prev    string
	started bool
	n       int64
}

// Parse devolve a decisão e se a cadeia quebrou nesta linha. Depois de uma quebra a leitura segue da linha quebrada.
func (d *DecisionReader) Parse(line string) (Decision, bool, error) {
	m, err := parseLine(line)
	if err != nil {
		return Decision{}, false, err
	}
	line = strings.TrimRight(line, "\r\n")
	d.n++
	if !d.started {
		d.prev, d.started = d.Genesis, true
		if d.prev == "" {
			d.prev = sv(m, "prev")
		}
	}
	broken := audit.VerifyChain(d.prev, []string{line}) != 0
	h := sv(m, "hash")
	if h != "" {
		d.prev = h
	}
	// O aviso de linhas perdidas vale mesmo quando o resto da linha é recusado: a lacuna vai ao SIEM.
	dropped, _, dropErr := optInt(m, "dropped_before", 0, 1<<53)
	if dropErr != nil {
		dropped = -1 // presente e ilegível: houve perda, de tamanho desconhecido
	}
	fail := func() (Decision, bool, error) { return Decision{DroppedBefore: dropped}, broken, ErrLine }
	// O gate sempre escreve v, seq e ts; linha sem eles, com tipo errado ou fora da gramática é recusada (a cadeia
	// já andou acima): nunca vira zero, hora da ingestão ou texto vazio.
	if v, ok := iv(m, "v"); !ok || v != 1 || dropErr != nil {
		return fail()
	}
	seq, okSeq := iv(m, "seq")
	if !okSeq || seq < 1 {
		return fail()
	}
	if strFields(m, "ts", "gate", "rid", "caller", "htm", "route", "mode", "decision", "reason", "jkt", "device_id",
		"x5t#S256", "sub_hash", "config", "flow_level", "flow_reason", "event", "prev", "hash") != nil {
		return fail()
	}
	at, err := utcTime(sv(m, "ts"))
	if err != nil {
		return fail()
	}
	out := Decision{Seq: seq, Hash: h, At: at, RID: sv(m, "rid"), Method: strings.ToUpper(sv(m, "htm")), Route: sv(m, "route"), Mode: sv(m, "mode"),
		Decision: sv(m, "decision"), Reason: sv(m, "reason"), JKT: sv(m, "jkt"), DeviceID: sv(m, "device_id"), X5t: sv(m, "x5t#S256"),
		SubHash: sv(m, "sub_hash"), FlowLevel: sv(m, "flow_level"), FlowReason: sv(m, "flow_reason"), Event: sv(m, "event") != "",
		DroppedBefore: dropped}
	if out.Event {
		return out, broken, nil
	}
	// Método e rota: o gate aceita qualquer método e qualquer id de rota, e a entrada guarda só a forma curta. Fora
	// dela, o campo fica vazio e a perda é contada; a linha (decisão, aparelho, conta) segue.
	if out.Method != "" && !methodRe.MatchString(out.Method) {
		out.Method, out.Blanked = "", out.Blanked+1
	}
	if out.Route != "" && !routeRe.MatchString(out.Route) {
		out.Route, out.Blanked = "", out.Blanked+1
	}
	// Decisão e motivos vêm também das extensões do gate, sem gramática garantida: fora dela ficam vazios (decisão
	// desconhecida, que os gatilhos tratam como "pode ter chegado ao backend") e a perda é contada.
	if out.Decision != "" && !decisions[out.Decision] || out.Decision == "" {
		out.Decision, out.Blanked = "", out.Blanked+1
	}
	if out.Reason != "" && !reasonRe.MatchString(out.Reason) {
		out.Reason, out.Blanked = "", out.Blanked+1
	}
	if out.FlowReason != "" && !reasonRe.MatchString(out.FlowReason) {
		out.FlowReason, out.Blanked = "", out.Blanked+1
	}
	// Modo e nível de fluxo são do próprio gate: fora da gramática recusam a linha em vez de virar texto vazio.
	for _, ok := range []bool{
		out.Mode == "" || modeRe.MatchString(out.Mode),
		out.FlowLevel == "" || flowLevels[out.FlowLevel],
	} {
		if !ok {
			return fail()
		}
	}
	// Linha de decisão: rid, decisão e status são sempre escritos.
	st, ok := iv(m, "status")
	if !ok || st < 100 || st > 599 || !ridRe.MatchString(out.RID) {
		return fail()
	}
	out.Status = int(st)
	return out, broken, nil
}

// Line é o número de linhas lidas.
func (d *DecisionReader) Line() int64 { return d.n }

// Feed é uma linha do feed de histórico do gate: o caminho já normalizado e os nomes da query.
type Feed struct {
	RID, Path string
	Params    []string
}

// ParseFeed lê {"v":1,"rid":…,"path":…,"params":[…]}.
func ParseFeed(line string) (Feed, error) {
	m, err := parseLine(line)
	if err != nil {
		return Feed{}, err
	}
	f := Feed{RID: sv(m, "rid"), Path: sv(m, "path")}
	if !ridRe.MatchString(f.RID) || f.Path == "" {
		return Feed{}, ErrLine
	}
	if v, present := m["params"]; present && v != nil {
		ps, ok := v.([]any)
		if !ok || len(ps) > 64 {
			return Feed{}, ErrLine
		}
		for _, x := range ps {
			s, ok := x.(string)
			if !ok {
				return Feed{}, ErrLine
			}
			f.Params = append(f.Params, s)
		}
	}
	return f, nil
}

// FeedLine é a linha que o gate escreve (BK-DH19).
func FeedLine(rid, path string, params []string) string { return norm.FeedLine(rid, path, params) }

// Access é o que a história usa do access log do Envoy. Números desconhecidos ficam em -1.
type Access struct {
	RID                           string
	Code                          int
	Source                        string
	DurationMS, BytesIn, BytesOut int64
	PeerCert                      string // forma x5t#S256 (base64url do SHA-256)
}

// ParseAccess lê uma linha do access log no formato JSON de referência.
func ParseAccess(line string) (Access, error) {
	m, err := parseLine(line)
	if err != nil {
		return Access{}, err
	}
	// Campo presente fora do tipo ou da faixa recusa a linha; ausente ou null fica desconhecido (-1, ""). O código 0
	// é o que o Envoy escreve quando não houve resposta; null, no json_format, é valor ausente (pedido sem certificado).
	for _, k := range []string{"source", "peer_cert"} {
		if v, present := m[k]; present && v == nil {
			delete(m, k)
		}
	}
	if strFields(m, "request_id", "source", "peer_cert") != nil {
		return Access{}, ErrLine
	}
	// "-" é como o Envoy escreve valor ausente (pedido sem certificado de cliente, origem desconhecida)
	for _, k := range []string{"source", "peer_cert"} {
		if m[k] == "-" {
			delete(m, k)
		}
	}
	a := Access{RID: sv(m, "request_id"), DurationMS: -1, BytesIn: -1, BytesOut: -1}
	if !ridRe.MatchString(a.RID) {
		return Access{}, ErrLine
	}
	c, present, err := optInt(m, "code", 0, 599)
	if err != nil || present && c != 0 && c < 100 {
		return Access{}, ErrLine
	}
	a.Code = int(c)
	for _, f := range []struct {
		k   string
		dst *int64
	}{{"duration", &a.DurationMS}, {"bytes_in", &a.BytesIn}, {"bytes_out", &a.BytesOut}} {
		n, present, err := optInt(m, f.k, 0, 1<<53)
		if err != nil {
			return Access{}, ErrLine
		}
		if present {
			*f.dst = n
		}
	}
	if src := sv(m, "source"); src != "" {
		ip, err := netip.ParseAddr(src)
		if err != nil {
			return Access{}, ErrLine
		}
		a.Source = ip.String()
	}
	if pc := strings.ToLower(sv(m, "peer_cert")); pc != "" {
		raw, err := hex.DecodeString(pc)
		if err != nil || len(raw) != 32 {
			return Access{}, ErrLine
		}
		a.PeerCert = base64.RawURLEncoding.EncodeToString(raw)
	}
	return a, nil
}

// ParseDivert lê {"v":1,"rid":…,"divert":true}.
func ParseDivert(line string) (string, error) {
	m, err := parseLine(line)
	if err != nil {
		return "", err
	}
	rid := sv(m, "rid")
	if d, _ := m["divert"].(bool); !d || !ridRe.MatchString(rid) {
		return "", ErrLine
	}
	return rid, nil
}

var sensorRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ParseEgressBlock lê uma linha do possessio-collector (-out) e devolve hora e sensor de um egress_blocked (S-0037,
// BK-N217); ok falso para qualquer outra linha.
func ParseEgressBlock(line string) (time.Time, string, bool) {
	b, ok := ParseEgressBlocked(line)
	if !ok || !b.Known {
		return time.Time{}, "", false
	}
	return b.At, b.Sensor, true
}

// EgressBlock é um bloqueio de saída aceito pelo coletor. From/To cobrem as horas reais dos bloqueios
// (blocked[].last; o "at" do coletor é a hora em que ele aceitou o envelope, que pode vir minutos depois). Known diz
// se sensor e hora foram lidos; sem eles o bloqueio ainda dispara, com sensor "unknown" e a hora da leitura.
type EgressBlock struct {
	At, From, To time.Time
	Sensor       string
	Known        bool
}

// ParseEgressBlocked lê uma linha egress_blocked aceita; ok=false quando a linha não é uma.
func ParseEgressBlocked(line string) (EgressBlock, bool) {
	m, err := parseLine(line)
	if err != nil || sv(m, "event") != "egress_blocked" || sv(m, "result") != "accepted" {
		return EgressBlock{}, false
	}
	b := EgressBlock{Sensor: sv(m, "sensor"), Known: true}
	if !sensorRe.MatchString(b.Sensor) {
		b.Sensor, b.Known = "unknown", false
	}
	if at, err := time.Parse(time.RFC3339Nano, sv(m, "at")); err == nil {
		b.At, b.From, b.To = at, at, at
	} else {
		b.Known = false
	}
	bl, isList := m["blocked"].([]any)
	if _, present := m["blocked"]; present && !isList {
		b.Known = false
	}
	unreadable := false
	if isList {
		for _, x := range bl {
			o, _ := x.(map[string]any)
			last, err := time.Parse(time.RFC3339Nano, sv(o, "last"))
			if err != nil {
				unreadable = true
				continue
			}
			if b.From.IsZero() || last.Before(b.From) {
				b.From = last
			}
			if b.To.IsZero() || last.After(b.To) {
				b.To = last
			}
			if b.At.IsZero() {
				b.At = last
			}
		}
	}
	if unreadable || !isList && !b.Known {
		// hora de bloqueio ilegível: pode ter sido bem antes da entrega; a janela vai até lateWindow antes dela
		b.Known = false
		if !b.At.IsZero() {
			b.From = b.At.Add(-lateWindow)
		}
	}
	return b, true
}

// canonicalIP devolve o endereço na forma canônica (4em6 desfeito), ou "" se não é endereço.
func canonicalIP(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return a.Unmap().WithZone("").String()
}

func quote(s string) string { return norm.Quote(s) }
