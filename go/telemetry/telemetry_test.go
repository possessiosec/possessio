// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package telemetry

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

func newSan(t *testing.T) (*Sanitizer, *Drops) {
	t.Helper()
	d := &Drops{}
	s, err := NewSanitizer("tenant-a", testKey, "telemetry-1.example.com", d)
	if err != nil {
		t.Fatal(err)
	}
	return s, d
}

var at = time.Date(2027, 1, 15, 8, 0, 0, 123456789, time.UTC)

func gateRaw() Raw {
	return Raw{Source: "gate", Type: "gate.decision", Outcome: "deny", Reason: "proof.MISSING", Component: "gate", At: at,
		Attrs: map[string]any{"rid": "r-1", "route": "pix", "mode": "enforce", "decision": "deny", "status": 401,
			"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", "sub": "12345678901"}}
}

// --- validador mínimo do JSON Schema da spec (só as palavras que o esquema usa) ---

type schema map[string]any

func loadSchema(t *testing.T) schema {
	t.Helper()
	b, err := os.ReadFile("../../spec/suite/telemetry-event.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s schema
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(s map[string]any, v any) string {
	if c, ok := s["const"]; ok && v != c {
		return "const"
	}
	if e, ok := s["enum"].([]any); ok {
		found := false
		for _, x := range e {
			found = found || x == v
		}
		if !found {
			return "enum"
		}
	}
	if of, ok := s["oneOf"].([]any); ok {
		n := 0
		for _, sub := range of {
			if validate(sub.(map[string]any), v) == "" {
				n++
			}
		}
		if n != 1 {
			return "oneOf"
		}
	}
	switch s["type"] {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			return "type object"
		}
		req, _ := s["required"].([]any)
		for _, r := range req {
			if _, ok := m[r.(string)]; !ok {
				return "required " + r.(string)
			}
		}
		if mp, ok := s["maxProperties"].(float64); ok && float64(len(m)) > mp {
			return "maxProperties"
		}
		props, _ := s["properties"].(map[string]any)
		for k, x := range m {
			if pn, ok := s["propertyNames"].(map[string]any); ok {
				if e := validate(pn, k); e != "" {
					return "propertyNames " + k
				}
			}
			if ps, ok := props[k]; ok {
				if e := validate(ps.(map[string]any), x); e != "" {
					return k + ": " + e
				}
			} else if ap, ok := s["additionalProperties"]; ok {
				if ap == false {
					return "additional " + k
				}
				if e := validate(ap.(map[string]any), x); e != "" {
					return k + ": " + e
				}
			}
		}
	case "string":
		str, ok := v.(string)
		if !ok {
			return "type string"
		}
		if p, ok := s["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(str) {
			return "pattern"
		}
		if ml, ok := s["maxLength"].(float64); ok && float64(len([]rune(str))) > ml {
			return "maxLength"
		}
	case "integer":
		f, ok := v.(float64)
		if !ok || f != float64(int64(f)) {
			return "type integer"
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return "type boolean"
		}
	case nil:
		if p, ok := s["pattern"].(string); ok {
			if str, isStr := v.(string); isStr && !regexp.MustCompile(p).MatchString(str) {
				return "pattern"
			}
		}
	}
	return ""
}

func schemaCheck(t *testing.T, s schema, line []byte) {
	t.Helper()
	var v any
	if err := json.Unmarshal(line, &v); err != nil {
		t.Fatalf("JSON inválido: %v: %s", err, line)
	}
	if e := validate(s, v); e != "" {
		t.Fatalf("fora do esquema (%s): %s", e, line)
	}
}

// TT-01
func TestEventJSONMatchesSchemaAndRefusesOutsiders(t *testing.T) {
	s := loadSchema(t)
	san, _ := newSan(t)
	e, ok := san.Clean(gateRaw())
	if !ok {
		t.Fatal("evento do gate recusado")
	}
	line := e.JSON()
	schemaCheck(t, s, line)
	if !strings.HasPrefix(string(line), `{"v":1,"id":"`) || !strings.Contains(string(line), `"ts":"2027-01-15T08:00:00.123Z"`) {
		t.Fatalf("ordem ou carimbo: %s", line)
	}
	for _, bad := range []string{
		`{"v":1,"id":"AAAAAAAAAAAAAAAAAAAAAA","ts":"2027-01-15T08:00:00.123Z","tenant":"a","source":"gate","type":"gate.decision","severity":"info","outcome":"allow","reason":"x.Y","extra":1}`,
		`{"v":2,"id":"AAAAAAAAAAAAAAAAAAAAAA","ts":"2027-01-15T08:00:00.123Z","tenant":"a","source":"gate","type":"gate.decision","severity":"info","outcome":"allow","reason":"x.Y"}`,
		`{"v":1,"id":"AAAAAAAAAAAAAAAAAAAAAA","ts":"2027-01-15T08:00:00.123Z","tenant":"a","source":"gate","type":"gate.decision","severity":"info","outcome":"allow","reason":"free text"}`,
		`{"v":1,"id":"AAAAAAAAAAAAAAAAAAAAAA","ts":"2027-01-15T08:00:00.123Z","tenant":"a","source":"gate","type":"gate.decision","severity":"info","outcome":"allow","reason":"x.Y","attrs":{"k":[1]}}`,
	} {
		var v any
		if err := json.Unmarshal([]byte(bad), &v); err != nil {
			t.Fatal(err)
		}
		if validate(s, v) == "" {
			t.Fatalf("o validador aceitou: %s", bad)
		}
	}
}

func TestEveryCatalogTypeValidates(t *testing.T) {
	s := loadSchema(t)
	san, _ := newSan(t)
	for typ, spec := range Catalog {
		r := Raw{Source: spec.Source, Type: typ, Outcome: "info", Reason: "telemetry.TEST", At: at, Attrs: map[string]any{}}
		for k, kind := range spec.Attrs {
			switch kind {
			case Int:
				r.Attrs[k] = 7
			case Bool:
				r.Attrs[k] = true
			case Path:
				r.Attrs[k] = "/v1/items/{id}"
			default:
				r.Attrs[k] = "value-1"
			}
		}
		e, ok := san.Clean(r)
		if !ok {
			t.Fatalf("%s recusado", typ)
		}
		for k := range spec.Attrs {
			if _, ok := e.Attrs[k]; !ok {
				t.Fatalf("%s perdeu atributos: %v", typ, e.Attrs)
			}
		}
		for k := range e.Attrs { // além dos declarados, só os de BK-T15
			if _, ok := spec.Attrs[k]; !ok && k != "attack" && k != "cwe" {
				t.Fatalf("%s com atributo %s fora do catálogo", typ, k)
			}
		}
		schemaCheck(t, s, e.JSON())
	}
}

// TT-02, BK-T11
func TestUndeclaredAttributesAndBadReasonsAreDroppedAndCounted(t *testing.T) {
	san, d := newSan(t)
	r := gateRaw()
	r.Attrs["authorization"] = "x"
	r.Attrs["path"] = "/v1/pix?cpf=1"
	r.Reason = "token expired!"
	e, ok := san.Clean(r)
	if !ok {
		t.Fatal("recusado inteiro")
	}
	if _, has := e.Attrs["authorization"]; has {
		t.Fatal("atributo não declarado saiu")
	}
	if _, has := e.Attrs["path"]; has {
		t.Fatal("path não é atributo do gate.decision")
	}
	if e.Reason != "telemetry.UNKNOWN_REASON" {
		t.Fatalf("motivo livre deveria virar UNKNOWN_REASON: %s", e.Reason)
	}
	snap := d.Snapshot()
	if snap["gate/field"] != 2 || snap["gate/reason"] != 1 {
		t.Fatalf("contadores: %v", snap)
	}
	if _, ok := san.Clean(Raw{Source: "gate", Type: "waf.match"}); ok {
		t.Fatal("tipo de outra fonte aceito")
	}
	if _, ok := san.Clean(Raw{Source: "gate", Type: "gate.unknown"}); ok {
		t.Fatal("tipo fora do catálogo aceito")
	}
	if d.Snapshot()["gate/type"] != 2 {
		t.Fatalf("contadores: %v", d.Snapshot())
	}
}

// TT-03
func TestSecretLookingValuesAreDropped(t *testing.T) {
	san, d := newSan(t)
	for _, v := range []string{
		"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1In0.c2ln",
		"-----BEGIN PRIVATE KEY-----",
		"Bearer abcdefghijklmnop",
		"DPoP eyJ0eXAiOiJkcG9wK2p3dCJ9",
		`{"kty":"EC","d":"secret"}`,
		"session=abcdef123",
		"line\nbreak",
		"nul\x00",
		"bad\xffutf8",
		"sep ",
		strings.Repeat("a", 257),
	} {
		r := gateRaw()
		r.Attrs = map[string]any{"route": v}
		e, _ := san.Clean(r)
		if _, has := e.Attrs["route"]; has {
			t.Fatalf("valor %q saiu", v)
		}
	}
	snap := d.Snapshot()
	if snap["gate/secret"] != 6 || snap["gate/value"] != 5 {
		t.Fatalf("contadores: %v", snap)
	}
}

// TT-04
func TestPseudonymsStablePerKeyAndKind(t *testing.T) {
	san, _ := newSan(t)
	other, _ := NewSanitizer("tenant-a", []byte("ffffffffffffffffffffffffffffffff"), "h", &Drops{})
	a, _ := san.Clean(gateRaw())
	b, _ := san.Clean(gateRaw())
	c, _ := other.Clean(gateRaw())
	if a.Attrs["sub"] != b.Attrs["sub"] || a.Attrs["sub"] == c.Attrs["sub"] {
		t.Fatalf("estável por chave, diferente entre chaves: %v %v %v", a.Attrs["sub"], b.Attrs["sub"], c.Attrs["sub"])
	}
	p := a.Attrs["sub"].(string)
	if !regexp.MustCompile(`^p1:[A-Za-z0-9_-]{22}$`).MatchString(p) || strings.Contains(p, "12345678901") {
		t.Fatalf("pseudônimo: %s", p)
	}
	if Pseudonym(testKey, "sub", "x") == Pseudonym(testKey, "device", "x") {
		t.Fatal("tipos diferentes precisam de pseudônimos diferentes")
	}
	if a.ID == b.ID {
		t.Fatal("id repetido")
	}
	if _, err := NewSanitizer("t", []byte("short"), "h", &Drops{}); err == nil {
		t.Fatal("chave curta aceita")
	}
}

func TestSeverityDefaultsAndOverride(t *testing.T) {
	san, _ := newSan(t)
	e, _ := san.Clean(gateRaw())
	if e.Severity != Notice {
		t.Fatalf("deny é notice: %v", e.Severity)
	}
	r := gateRaw()
	r.Level = "warning"
	e, _ = san.Clean(r)
	if e.Severity != Warning {
		t.Fatalf("override: %v", e.Severity)
	}
	r.Level = "nonsense"
	e, _ = san.Clean(r)
	if e.Severity != Notice {
		t.Fatalf("nível inválido volta ao padrão: %v", e.Severity)
	}
}

type stuckSink struct {
	mu    sync.Mutex
	block chan struct{}
	got   []Event
}

func (s *stuckSink) Name() string { return "stuck" }
func (s *stuckSink) Offer(e Event) bool {
	<-s.block // um destino mal escrito que bloqueia
	s.mu.Lock()
	s.got = append(s.got, e)
	s.mu.Unlock()
	return true
}

type memSink struct {
	mu  sync.Mutex
	got []Event
}

func (s *memSink) Name() string { return "mem" }
func (s *memSink) Offer(e Event) bool {
	s.mu.Lock()
	s.got = append(s.got, e)
	s.mu.Unlock()
	return true
}
func (s *memSink) events() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Event(nil), s.got...)
}

type memTrail struct {
	mu    sync.Mutex
	types []string
}

func (m *memTrail) Append(typ string, fields []audit.Field) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.types = append(m.types, typ)
	return uint64(len(m.types)), nil
}

// TT-06: Emit volta em tempo limitado mesmo com o worker preso num destino; descartes contados.
func TestEmitNeverBlocksAndCountsDrops(t *testing.T) {
	san, d := newSan(t)
	stuck := &stuckSink{block: make(chan struct{})}
	b := NewBus(BusOptions{Queue: 8, Sanitizer: san, Drops: d})
	b.SetSinks([]Sink{stuck})
	b.Start()
	t0 := time.Now()
	for i := 0; i < 10000; i++ {
		b.Emit(gateRaw())
	}
	if el := time.Since(t0); el > 500*time.Millisecond {
		t.Fatalf("10000 Emit levaram %v", el)
	}
	if d.Snapshot()["gate/bus_full"] == 0 {
		t.Fatalf("fila cheia sem contagem: %v", d.Snapshot())
	}
	close(stuck.block)
	b.Close()
}

func TestEmitSurvivesPanickingSinkAndNilAttrs(t *testing.T) {
	san, d := newSan(t)
	mem := &memSink{}
	b := NewBus(BusOptions{Queue: 64, Sanitizer: san, Drops: d})
	b.SetSinks([]Sink{panicSink{}, mem})
	b.Start()
	b.Emit(Raw{Source: "gate", Type: "gate.decision", Reason: "proof.MISSING"})
	b.Close()
	if len(mem.events()) != 1 {
		t.Fatalf("o destino bom não recebeu: %d", len(mem.events()))
	}
	if d.Snapshot()["panic/sink"] != 1 {
		t.Fatalf("pânico do destino não contado: %v", d.Snapshot())
	}
}

type panicSink struct{}

func (panicSink) Name() string     { return "panic" }
func (panicSink) Offer(Event) bool { panic("boom") }

// BK-T40: classe auditoria vai à trilha antes de sair; o resto não.
func TestAuditClassGoesToTrailFirst(t *testing.T) {
	san, d := newSan(t)
	tr := &memTrail{}
	mem := &memSink{}
	b := NewBus(BusOptions{Queue: 64, Sanitizer: san, Drops: d, Trail: tr})
	b.SetSinks([]Sink{mem})
	b.Start()
	b.Emit(gateRaw())
	b.Emit(Raw{Source: "panel", Type: "panel.siem_destination_changed", Outcome: "change", Reason: "panel.CREATE",
		Attrs: map[string]any{"actor": "CN=op1", "destination": "d1", "op": "create"}})
	b.Emit(Raw{Source: "deceive", Type: "deceive.mode_change", Outcome: "change", Reason: "deceive.OFF_TO_MONITOR"})
	b.Close()
	if strings.Join(tr.types, ",") != "panel.siem_destination_changed,deceive.mode_change" {
		t.Fatalf("na trilha: %v", tr.types)
	}
	if len(mem.events()) != 3 {
		t.Fatalf("todos saem para os destinos: %d", len(mem.events()))
	}
}

// BK-T31, BK-T33
func TestTickReportsDropDeltasAndHeartbeat(t *testing.T) {
	san, d := newSan(t)
	mem := &memSink{}
	b := NewBus(BusOptions{Queue: 64, Sanitizer: san, Drops: d})
	b.SetSinks([]Sink{mem})
	b.Start()
	d.Add("gate", "field", 3)
	b.Tick()
	b.Tick()
	b.Close()
	var hb, dr int
	for _, e := range mem.events() {
		switch e.Type {
		case "telemetry.heartbeat":
			hb++
		case "telemetry.dropped":
			dr++
			if e.Attrs["count"] != int64(3) || e.Attrs["cause"] != "gate/field" {
				t.Fatalf("delta: %v", e.Attrs)
			}
		}
	}
	if hb != 2 || dr != 1 {
		t.Fatalf("heartbeats %d, dropped %d", hb, dr)
	}
}

func FuzzSanitizerOutputIsAlwaysValidJSONOneLine(f *testing.F) {
	f.Add("pix", "proof.MISSING", "x")
	f.Add("a\"b\\c]d|e=f\tg", "a.B", " ")
	san, _ := NewSanitizer("tenant-a", testKey, "h", &Drops{})
	f.Fuzz(func(t *testing.T, route, reason, sub string) {
		r := gateRaw()
		r.Reason = reason
		r.Attrs = map[string]any{"route": route, "sub": sub, "rid": route + sub}
		e, ok := san.Clean(r)
		if !ok {
			return
		}
		line := e.JSON()
		var v map[string]any
		if err := json.Unmarshal(line, &v); err != nil {
			t.Fatalf("JSON inválido %v: %q", err, line)
		}
		if strings.ContainsAny(string(line), "\n\r") {
			t.Fatalf("quebra de linha: %q", line)
		}
	})
}

// S-0019: o evento da troca de destino chega aos destinos antigos antes de a troca valer.
func TestEmitWaitDeliversToCurrentSinksBeforeReturning(t *testing.T) {
	san, d := newSan(t)
	old := &memSink{}
	b := NewBus(BusOptions{Queue: 64, Sanitizer: san, Drops: d})
	b.SetSinks([]Sink{old})
	b.Start()
	ok := b.EmitWait(Raw{Source: "panel", Type: "panel.siem_destination_changed", Outcome: "change", Reason: "panel.REPLACE",
		Attrs: map[string]any{"destination": "d1", "op": "replace"}}, time.Second)
	b.SetSinks(nil)
	b.Close()
	if !ok || len(old.events()) != 1 {
		t.Fatalf("o destino antigo precisa receber antes da troca: ok=%v %d", ok, len(old.events()))
	}
	stopped := NewBus(BusOptions{Queue: 1, Sanitizer: san})
	t0 := time.Now()
	if stopped.EmitWait(gateRaw(), 50*time.Millisecond) || time.Since(t0) > time.Second {
		t.Fatal("sem worker, EmitWait volta falso no prazo")
	}
}

// BK-T20: cookie de sessão sem o prefixo Cookie: também é segredo, pelos nomes comuns (sufixo session/sessid/sid).
func TestSessionCookieNamesAreSecret(t *testing.T) {
	for _, v := range []string{"JSESSIONID=CANARY0123456789ABCDEF", "PHPSESSID=CANARY0123456789abcdef", "ASP.NET_SessionId=abc",
		"connect.sid=s%3Aabc", "laravel_session=abc", "ci_session=abc", "_session_id=abc", "PLAY_SESSION=abc",
		"SESS0123456789abcdef0123456789abcdef=abc", "SSESS0123456789abcdef0123456789abcdef=abc", "x; sid=abc",
		"csrftoken=abc", "CFTOKEN=abc", "session=abc", "SessionID=abc"} {
		if got := cleanString(v); got != "secret" {
			t.Errorf("%q: %q", v, got)
		}
	}
	for _, v := range []string{"consid=1", "inside=1", "reason=ok", "sessions=3", "session_count=4", "path=/v1/sessions"} {
		if got := cleanString(v); got != "" {
			t.Errorf("falso positivo %q: %q", v, got)
		}
	}
}

// BK-T21: JWS/JWT compacto pela forma (cabeçalho base64url que decodifica para objeto JSON), não só pelo prefixo eyJ.
func TestCompactJWSByShape(t *testing.T) {
	b := base64.RawURLEncoding.EncodeToString
	sig := b([]byte(strings.Repeat("\x07", 64)))
	for _, v := range []string{
		b([]byte(`{ "typ":"dpop+jwt","alg":"ES256"}`)) + "." + b([]byte(`{ "htm":"POST"}`)) + "." + sig,
		b([]byte("{\n\"alg\":\"none\"}")) + "." + b([]byte(`{"sub":"u"}`)) + ".",
		"x " + b([]byte(`{  "alg":"HS256"}`)) + "." + b([]byte(`[1]`)) + "." + sig + " y",
		"a.b." + b([]byte(`{ "alg":"RSA-OAEP","enc":"A256GCM"}`)) + ".k.iv.ct.tag",
	} {
		if got := cleanString(v); got != "secret" {
			t.Errorf("%q: %q", v, got)
		}
	}
	for _, v := range []string{"api.example.com", "v1.2.3", "a.b.c", "/v1/x.y.z", "1.2.3.4", b([]byte("nojson")) + ".ab.cd"} {
		if got := cleanString(v); got != "" {
			t.Errorf("falso positivo %q: %q", v, got)
		}
	}
}
