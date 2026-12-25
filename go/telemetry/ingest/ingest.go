// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package ingest lê o que roda fora do processo Go (telemetry.md §9): o export JSON do Tetragon, o audit log JSON
// do Coraza, as linhas JSON do coletor (sensor e fence) e o log de decisão do gate. Toda linha é não confiável:
// jsonstrict, no máximo MaxLine bytes, profundidade 16, nada ecoado (BK-T76). Os parsers devolvem telemetry.Raw com
// identificadores crus; o Sanitizer do barramento aplica a lista de permissão e os pseudônimos.
package ingest

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/telemetry"
)

// MaxLine é o maior tamanho de linha aceito (256 KiB).
const MaxLine = 256 << 10

// ErrLine é o erro de qualquer linha recusada; nunca traz a linha.
var ErrLine = errors.New("ingest: line refused")

// Parser transforma uma linha em zero ou mais eventos.
type Parser interface {
	Parse(line string) ([]telemetry.Raw, error)
}

func parse(line string) (map[string]any, error) {
	if len(line) > MaxLine {
		return nil, ErrLine
	}
	m, err := jsonstrict.ParseObject(line)
	if err != nil {
		return nil, ErrLine
	}
	return m, nil
}

func obj(m map[string]any, path ...string) map[string]any {
	for _, k := range path {
		n, ok := m[k].(map[string]any)
		if !ok {
			return nil
		}
		m = n
	}
	return m
}

func str(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	s, _ := m[k].(string)
	return s
}

func num(m map[string]any, k string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[k].(type) {
	case int64:
		return v, true
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		return n, err == nil
	}
	return 0, false
}

func ts(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func codeOf(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
		case r == '-' || r == ' ' || r == '.':
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() == 0 {
		return "UNKNOWN"
	}
	return b.String()
}

// ---------------------------------------------------------------- Tetragon (BK-T75)

// Tetragon lê o export JSON (GetEventsResponse por linha): process_exec e process_kprobe; kprobe só de política
// possessio-*. Em Kubernetes, só pods com o rótulo possessio.component. Instalado no servidor, sem pod, o componente é o
// nome do binário; process_exec só conta quando um serviço da suíte executa outro programa, senão todo processo do
// servidor e cada healthcheck iriam ao SIEM. Nunca argumentos, ambiente ou cwd.
type Tetragon struct{ Ignored int }

// Parse implementa Parser.
func (t *Tetragon) Parse(line string) ([]telemetry.Raw, error) {
	m, err := parse(line)
	if err != nil {
		return nil, err
	}
	node, at := str(m, "node_name"), ts(str(m, "time"))
	if ev := obj(m, "process_exec"); ev != nil {
		p := obj(ev, "process")
		comp, attrs, ok := podAttrs(p, node)
		if p != nil && obj(p, "pod") == nil {
			parent := str(obj(ev, "parent"), "binary")
			// Filho e pai no mesmo contêiner: um postgres do próprio cliente no servidor, ou um binário copiado para
			// /tmp/possessio-x por qualquer usuário, não vira evento da suíte (ST-1146).
			box := str(p, "docker")
			if comp, ok = serviceName(parent); ok && parent != str(p, "binary") && box != "" && str(obj(ev, "parent"), "docker") == box {
				attrs = hostAttrs(p, node)
			} else {
				ok = false
			}
		}
		if !ok {
			t.Ignored++
			return nil, nil
		}
		return []telemetry.Raw{{Source: "tetragon", Type: "tetragon.process_exec", Outcome: "alert", Reason: "tetragon.PROCESS_EXEC",
			Component: comp, At: at, Attrs: attrs}}, nil
	}
	if ev := obj(m, "process_kprobe"); ev != nil {
		policy := str(ev, "policy_name")
		p := obj(ev, "process")
		comp, attrs, ok := podAttrs(p, node)
		if p != nil && obj(p, "pod") == nil {
			comp, attrs, ok = binaryName(str(p, "binary")), hostAttrs(p, node), true
		}
		rest, isOurs := strings.CutPrefix(policy, "possessio-")
		if !ok || !isOurs || rest == "" {
			t.Ignored++
			return nil, nil
		}
		attrs["policy"], attrs["function"], attrs["action"] = policy, str(ev, "function_name"), str(ev, "action")
		if args, ok := ev["args"].([]any); ok {
			for _, a := range args {
				am, _ := a.(map[string]any)
				if s := obj(am, "sock_arg"); s != nil {
					if d := str(s, "daddr"); d != "" {
						attrs["dst_ip"] = d
					}
					if p, ok := num(s, "dport"); ok {
						attrs["dst_port"] = p
					}
					break
				}
			}
		}
		return []telemetry.Raw{{Source: "tetragon", Type: "tetragon.process_kprobe", Outcome: "alert", Reason: "tetragon." + rest,
			Component: comp, At: at, Attrs: attrs}}, nil
	}
	t.Ignored++
	return nil, nil
}

// binaryName é o componente de um processo sem pod: o nome do binário, sem o prefixo possessio- (como no rótulo).
func binaryName(path string) string {
	n := strings.ToLower(path[strings.LastIndexByte(path, '/')+1:])
	n = strings.TrimPrefix(n, "possessio-")
	if len(n) > 48 {
		n = n[:48]
	}
	n = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, n)
	if n == "" || n[0] < 'a' || n[0] > 'z' {
		return "unknown"
	}
	return n
}

// serviceName diz se o binário é o de um serviço da pilha padrão, e qual.
func serviceName(path string) (string, bool) {
	base := path[strings.LastIndexByte(path, '/')+1:]
	switch {
	case strings.HasPrefix(base, "possessio-"), base == "envoy", base == "postgres", base == "redis-server":
		return binaryName(path), true
	}
	return "", false
}

func hostAttrs(p map[string]any, node string) map[string]any {
	attrs := map[string]any{"binary": str(p, "binary"), "container": str(p, "docker"), "node": node}
	for k, v := range attrs {
		if v == "" {
			delete(attrs, k)
		}
	}
	return attrs
}

func podAttrs(p map[string]any, node string) (string, map[string]any, bool) {
	pod := obj(p, "pod")
	comp := str(obj(pod, "pod_labels"), "possessio.component")
	if comp == "" {
		return "", nil, false
	}
	attrs := map[string]any{"binary": str(p, "binary"), "namespace": str(pod, "namespace"), "pod": str(pod, "name"),
		"container": str(obj(pod, "container"), "name"), "node": node}
	for k, v := range attrs {
		if v == "" {
			delete(attrs, k)
		}
	}
	return comp, attrs, true
}

// ---------------------------------------------------------------- Coraza (BK-T73)

// Coraza lê o audit log JSON (SecAuditLogFormat JSON). Um waf.match por transação com mensagens.
type Coraza struct{}

var tagOK = func(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/_.:-", r)) {
			return false
		}
	}
	return true
}

var severityNames = map[string]int64{"EMERGENCY": 0, "ALERT": 1, "CRITICAL": 2, "ERROR": 3, "WARNING": 4, "NOTICE": 5, "INFO": 6, "DEBUG": 7}

func wafSeverity(m map[string]any, k string) (int64, bool) {
	if n, ok := num(m, k); ok && n >= 0 && n <= 7 {
		return n, true
	}
	n, ok := severityNames[strings.ToUpper(str(m, k))]
	return n, ok
}

// Parse implementa Parser.
func (Coraza) Parse(line string) ([]telemetry.Raw, error) {
	m, err := parse(line)
	if err != nil {
		return nil, err
	}
	tx := obj(m, "transaction")
	msgs, _ := m["messages"].([]any)
	if tx == nil || len(msgs) == 0 {
		return nil, nil
	}
	var rules, tags []string
	seenTag := map[string]bool{}
	best := int64(-1)
	for _, x := range msgs {
		d := obj(map[string]any{"m": x}, "m", "data")
		if id, ok := num(d, "id"); ok && id > 0 && len(rules) < 32 {
			rules = append(rules, strconv.FormatInt(id, 10))
		}
		if s, ok := wafSeverity(d, "severity"); ok && (best < 0 || s < best) {
			best = s
		}
		ts, _ := d["tags"].([]any)
		for _, tg := range ts {
			s, _ := tg.(string)
			if tagOK(s) && !seenTag[s] && len(strings.Join(tags, ","))+len(s) < 250 {
				seenTag[s] = true
				tags = append(tags, s)
			}
		}
	}
	interrupted, _ := tx["is_interrupted"].(bool)
	engine := map[string]string{"on": "enforce", "detectiononly": "monitor", "off": "off"}[strings.ToLower(str(obj(tx, "producer"), "rule_engine"))]
	attrs := map[string]any{"tx": str(tx, "id"), "rules": strings.Join(rules, ","), "tags": strings.Join(tags, ","),
		"interrupted": interrupted, "method": strings.ToUpper(str(obj(tx, "request"), "method")), "client_ip": str(tx, "client_ip")}
	if engine != "" {
		attrs["engine"] = engine
	}
	if s, ok := num(obj(tx, "response"), "status"); ok {
		attrs["status"] = s
	}
	if best < 0 {
		best, _ = wafSeverity(tx, "highest_severity")
	}
	attrs["waf_severity"] = best
	for k, v := range attrs {
		if v == "" {
			delete(attrs, k)
		}
	}
	r := telemetry.Raw{Source: "waf", Type: "waf.match", Reason: "waf.RULE_MATCH", Level: "warning", Outcome: "alert", Component: "gate", Attrs: attrs}
	if u, ok := num(tx, "unix_timestamp"); ok && u > 0 {
		if u > 1e12 { // Coraza grava em nanossegundos em algumas versões
			r.At = time.Unix(0, u)
		} else {
			r.At = time.Unix(u, 0)
		}
	}
	switch {
	case interrupted:
		r.Reason, r.Level, r.Outcome = "waf.INTERRUPTED", "error", "deny"
	case engine == "monitor":
		r.Outcome = "monitor_allow"
	}
	return []telemetry.Raw{r}, nil
}

// ---------------------------------------------------------------- coletor: sensor e fence (BK-T74)

// Collector lê as linhas JSON do possessio-collector de referência.
type Collector struct{ Ignored int }

var fenceAlarms = map[string]bool{"fence_rolled_back": true, "fence_cleared": true, "fence_drift": true, "fence_refused": true}

// Parse implementa Parser.
func (c *Collector) Parse(line string) ([]telemetry.Raw, error) {
	m, err := parse(line)
	if err != nil {
		return nil, err
	}
	at, sensor := ts(str(m, "at")), str(m, "sensor")
	if str(m, "result") == "refused" {
		return []telemetry.Raw{{Source: "sensor", Type: "sensor.envelope_refused", Outcome: "refused", Reason: "sensor.ENVELOPE_REFUSED", At: at,
			Component: "collector", Attrs: map[string]any{}}}, nil
	}
	alarm, event := str(m, "alarm"), str(m, "event")
	base := func(typ, reason string, attrs map[string]any) telemetry.Raw {
		attrs["sensor"] = sensor
		for k, v := range attrs {
			if v == "" {
				delete(attrs, k)
			}
		}
		return telemetry.Raw{Source: strings.SplitN(typ, ".", 2)[0], Type: typ, Outcome: "alert", Reason: reason, At: at, Component: "sensor", Attrs: attrs}
	}
	switch {
	case event == "bypass_detected":
		var out []telemetry.Raw
		list, _ := m["bypass"].([]any)
		for _, x := range list {
			b, _ := x.(map[string]any)
			attrs := map[string]any{"remote": str(b, "remote"), "via": str(b, "source")}
			if p, ok := num(b, "port"); ok {
				attrs["port"] = p
			}
			if n, ok := num(b, "count"); ok {
				attrs["count"] = n
			}
			out = append(out, base("sensor.bypass_detected", "sensor.BYPASS", attrs))
			if len(out) >= 256 {
				break
			}
		}
		return out, nil
	case fenceAlarms[alarm]:
		attrs := map[string]any{"alarm": alarm}
		if p, ok := num(m, "port"); ok {
			attrs["port"] = p
		}
		r := base("fence.alarm", "fence."+codeOf(alarm), attrs)
		r.Component = "fence"
		return []telemetry.Raw{r}, nil
	case str(m, "fence_result") != "":
		res := str(m, "fence_result")
		attrs := map[string]any{"action": str(m, "action"), "result": res, "plan_hash": str(m, "plan_hash")}
		if p, ok := num(m, "port"); ok {
			attrs["port"] = p
		}
		r := base("fence.command", "fence."+codeOf(res), attrs)
		r.Outcome, r.Component = "change", "fence"
		if res == "refused" {
			r.Level = "warning"
		}
		return []telemetry.Raw{r}, nil
	case alarm != "":
		return []telemetry.Raw{base("sensor.alarm", "sensor."+codeOf(alarm),
			map[string]any{"alarm": alarm, "from": str(m, "from"), "to": str(m, "to")})}, nil
	}
	c.Ignored++
	return nil, nil
}

// ---------------------------------------------------------------- log de decisão do gate (BK-T44, BK-T70)

// GateLog lê o log de decisão encadeado do gate e confere a cadeia durante a leitura. Sem Genesis, a primeira
// linha dá o ponto de partida. Uma quebra gera audit.chain_broken e a leitura segue a partir da linha quebrada.
type GateLog struct {
	Genesis string
	prev    string
	started bool
	n       int64
}

// Parse implementa Parser.
func (g *GateLog) Parse(line string) ([]telemetry.Raw, error) {
	m, err := parse(line)
	if err != nil {
		return nil, err
	}
	g.n++
	var out []telemetry.Raw
	if !g.started {
		g.prev, g.started = g.Genesis, true
		if g.prev == "" {
			g.prev = str(m, "prev")
		}
	}
	if audit.VerifyChain(g.prev, []string{line}) != 0 {
		out = append(out, telemetry.Raw{Source: "audit", Type: "audit.chain_broken", Outcome: "alert", Reason: "audit.CHAIN_BROKEN",
			Component: "gate", Attrs: map[string]any{"trail": "gate", "line": g.n}})
	}
	if h, ok := m["hash"].(string); ok {
		g.prev = h
	}
	at := ts(str(m, "ts"))
	if n, ok := num(m, "dropped_before"); ok && n > 0 {
		out = append(out, telemetry.Raw{Source: "telemetry", Type: "telemetry.dropped", Outcome: "alert", Reason: "telemetry.DROPPED", At: at,
			Attrs: map[string]any{"cause": "gate/decision_log", "count": n}})
	}
	if ev := str(m, "event"); ev != "" {
		return append(out, bundleEvent(m, ev, at)), nil
	}
	status, _ := num(m, "status")
	r := telemetry.Raw{Source: "gate", Type: "gate.decision", Outcome: "info", Reason: str(m, "reason"), At: at, Component: "gate",
		Attrs: map[string]any{"rid": str(m, "rid"), "caller": str(m, "caller"), "method": str(m, "htm"), "route": str(m, "route"),
			"mode": str(m, "mode"), "decision": str(m, "decision"), "status": status, "config": str(m, "config"),
			"jkt": str(m, "jkt"), "device_id": str(m, "device_id"), "x5t": str(m, "x5t#S256"), "sub": str(m, "sub_hash"),
			"contract_action": str(m, "contract_action"), "contract_type": str(m, "contract_type"), "contract_field": str(m, "contract_field")}}
	switch str(m, "decision") {
	case "allow":
		r.Outcome, r.Level = "allow", "info"
	case "monitor-allow":
		r.Outcome, r.Level = "monitor_allow", "info"
	case "deny":
		r.Outcome = "deny"
	}
	if status >= 500 {
		r.Level = "warning"
	}
	if r.Reason == "" {
		r.Reason = "gate." + codeOf(str(m, "decision"))
	}
	for k, v := range r.Attrs {
		if v == "" {
			delete(r.Attrs, k)
		}
	}
	return append(out, r), nil
}

// ---------------------------------------------------------------- tail

// Tail segue um arquivo através de rotação (outro inode no caminho) e truncamento, devolvendo só linhas completas.
// Linhas acima de MaxLine são puladas e contadas. Poll não bloqueia e lê no máximo cerca de MaxPoll bytes por vez: a
// primeira leitura de um log já grande sai em partes, sem carregar o arquivo inteiro na memória (ST-1142).
type Tail struct {
	path        string
	f           *os.File
	off         int64
	buf         []byte
	skipping    bool
	atEnd       bool
	end         os.FileInfo // o arquivo e o tamanho na criação, quando começa do fim
	mark        int64       // onde começa a primeira linha ainda não devolvida: é o que o Cursor guarda
	resume      *Cursor
	maxPoll     int64
	Truncations int
	Oversized   int
	Rotations   int
}

// NewTail cria o seguidor; fromEnd começa no fim do arquivo atual (padrão para o Tetragon). O fim é o desta chamada,
// não o do primeiro Poll: linha escrita entre a partida e a primeira leitura é nova e sai.
func NewTail(path string, fromEnd bool) *Tail {
	t := &Tail{path: path, atEnd: fromEnd, maxPoll: MaxPoll}
	if fromEnd {
		if st, err := os.Stat(path); err == nil {
			t.end = st
		} else {
			t.atEnd = false // não existia na partida: tudo o que aparecer nele é novo
		}
	}
	return t
}

// MaxPoll é o teto de bytes lidos por Poll; o resto fica para o próximo.
const MaxPoll = 4 << 20

// Poll lê o que houver e devolve as linhas completas.
func (t *Tail) Poll() []string {
	var out []string
	if t.f == nil {
		f, err := os.Open(t.path)
		if err != nil {
			t.atEnd = false // não existia na partida: tudo o que aparecer nele é novo
			return nil
		}
		t.f, t.off, t.mark = f, 0, 0
		if t.resume != nil {
			t.resumeFrom(*t.resume)
			t.resume, t.atEnd = nil, false
		}
		if t.atEnd {
			// o mesmo arquivo da partida, sem truncamento: segue de onde ele terminava; outro (girado no meio) é novo
			if st, err := f.Stat(); err == nil && t.end != nil && os.SameFile(st, t.end) && st.Size() >= t.end.Size() {
				t.off, t.mark = t.end.Size(), t.end.Size()
			}
			t.atEnd, t.end = false, nil
		}
	}
	st, err := t.f.Stat()
	if err == nil && st.Size() < t.off {
		t.Truncations++
		t.off, t.mark, t.buf, t.skipping = 0, 0, nil, false
	}
	lines, drained := t.read()
	out = append(out, lines...)
	if !drained {
		return out // ainda há o que ler neste arquivo; a rotação espera o próximo Poll
	}
	if cur, err := os.Stat(t.path); err == nil && st != nil && !os.SameFile(cur, st) {
		lines, drained = t.read() // o resto do arquivo antigo
		out = append(out, lines...)
		if !drained {
			return out
		}
		_ = t.f.Close() // arquivo seguido só para leitura
		t.f, t.buf, t.skipping = nil, nil, false
		t.Rotations++
		out = append(out, t.Poll()...)
	}
	return out
}

// read devolve as linhas completas e se chegou ao fim do arquivo (false: parou no teto).
func (t *Tail) read() ([]string, bool) {
	var out []string
	chunk := make([]byte, 64<<10)
	for start := t.off; ; {
		if t.off-start >= t.maxPoll {
			return out, false
		}
		n, err := t.f.ReadAt(chunk, t.off)
		if n > 0 {
			t.off += int64(n)
			data := chunk[:n]
			for len(data) > 0 {
				i := indexByte(data, '\n')
				if i < 0 {
					if !t.skipping {
						t.buf = append(t.buf, data...)
						if len(t.buf) > MaxLine {
							t.buf, t.skipping = nil, true
							t.Oversized++
						}
					}
					break
				}
				if !t.skipping {
					t.buf = append(t.buf, data[:i]...)
					if len(t.buf) <= MaxLine {
						out = append(out, string(t.buf))
					} else {
						t.Oversized++
					}
				}
				t.buf, t.skipping = nil, false
				data = data[i+1:]
				t.mark = t.off - int64(len(data))
			}
		}
		if err != nil || n == 0 {
			return out, true
		}
	}
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// Close fecha o arquivo.
func (t *Tail) Close() {
	if t.f != nil {
		_ = t.f.Close() // arquivo seguido só para leitura
		t.f = nil
	}
}

// bundleEvent mapeia uma linha de evento do log do gate (gate.Event, BK-R15: cpsync.applied, refused, stale...) para
// bundle.sync. A linha já está na cadeia do gate, que é a trilha de referência desses eventos.
func bundleEvent(m map[string]any, ev string, at time.Time) telemetry.Raw {
	attrs := map[string]any{"event": ev, "digest": str(m, "digest"), "diff": str(m, "diff"), "signers": str(m, "signers"),
		"deadline": str(m, "deadline"), "loosened": str(m, "loosened")}
	for _, k := range []string{"version", "prev_version"} {
		if n, ok := num(m, k); ok {
			attrs[k] = n
		}
	}
	if l := str(m, "loosening"); l == "true" || l == "false" {
		attrs["loosening"] = l == "true"
	}
	for k, v := range attrs {
		if v == "" {
			delete(attrs, k)
		}
	}
	r := telemetry.Raw{Source: "bundle", Type: "bundle.sync", Outcome: "change", At: at, Component: "gate", Attrs: attrs,
		Reason: str(m, "reason")}
	if r.Reason == "" {
		r.Reason = "bundle." + codeOf(ev)
	}
	switch {
	case str(m, "severity") == "alarm":
		r.Level, r.Outcome = "alert", "alert"
	case strings.HasSuffix(ev, "refused") || strings.HasSuffix(ev, "failed") || str(m, "loosening") == "true":
		r.Level = "warning"
	}
	return r
}
