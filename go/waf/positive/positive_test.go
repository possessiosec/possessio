// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

var ex = Extractor{Key: []byte("0123456789abcdef0123456789abcdef"), Limits: DefaultLimits()}

func get(path string) Request { return Request{Site: "app.example", Method: "GET", Path: path} }

func post(path, ctype, body string) Request {
	return Request{Site: "app.example", Method: "POST", Path: path,
		Headers: [][2]string{{"content-type", ctype}}, Body: []byte(body)}
}

func learned(reqs ...Request) *Model {
	m := New()
	for _, r := range reqs {
		m.Learn(ex.Extract(r))
	}
	return m
}

func codes(rs []Reason) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Code)
	}
	return strings.Join(out, ",")
}

// PMT-01: a shape, and its log line, carry no request value (BK-PM3, ST-764).
func TestShapeCarriesNoValue(t *testing.T) {
	s := ex.Extract(post("/login?next=SEGREDO-NA-QUERY", "application/x-www-form-urlencoded", "user=ana&pass=SenhaSecreta123"))
	line, ok := ShapeLine("req-1", s)
	if !ok {
		t.Fatal("no line")
	}
	for _, v := range []string{"SenhaSecreta123", "SEGREDO-NA-QUERY", "ana"} {
		if strings.Contains(line, v) {
			t.Fatalf("value %q in the shape line: %s", v, line)
		}
	}
	tx, back, ok := ParseShapeLine(line)
	if !ok || tx != "req-1" || back.Route != s.Route || len(back.Values["pass"]) != 1 || back.Values["pass"][0].Hash != s.Values["pass"][0].Hash {
		t.Fatalf("round trip: %v %+v", ok, back)
	}
	if _, ok := ShapeLine("bad id with spaces", s); ok {
		t.Fatal("a request without a usable id must not be logged for learning")
	}
}

// PMT-02: unknown is refused; known passes (BK-PM1, BK-PM2).
func TestUnknownIsRefused(t *testing.T) {
	m := learned(get("/busca?q=cadeira+gamer"), get("/busca?q=mesa"))
	for _, c := range []struct {
		r    Request
		want string
	}{
		{get("/busca?q=sofa"), ""},
		{get("/admin?q=x"), ReasonRoute},
		{get("/busca?q=x&debug=1"), ReasonName},
		{Request{Site: "outro.example", Method: "GET", Path: "/busca?q=x"}, ReasonRoute},
		{post("/busca", "application/json", `{"q":"x"}`), ReasonRoute},
	} {
		if got := codes(m.Judge(ex.Extract(c.r))); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.r.Method, c.r.Path, got, c.want)
		}
	}
	h := get("/busca?q=x")
	h.Headers = [][2]string{{"x-debug", "1"}}
	if got := codes(m.Judge(ex.Extract(h))); got != ReasonHeader {
		t.Errorf("unknown non-standard header: %q", got)
	}
	h.Headers = [][2]string{{"x-request-id", "abc"}, {"x-forwarded-proto", "https"}}
	if got := codes(m.Judge(ex.Extract(h))); got != "" {
		t.Errorf("edge headers are not the client's: %q", got)
	}
}

// PMT-03: free text accepts common punctuation (fix C) and any letter or combining mark (fix D); syntax
// punctuation, control, invalid UTF-8, symbols and new digits stay refused (BK-PM10, ST-762).
func TestFreeText(t *testing.T) {
	m := learned(get("/busca?q=cadeira+gamer"), get("/busca?q=mesa+de+canto"))
	pass := []string{"micro-ondas", "pão d'água", "fone, sem fio", "capa p/ celular (grande)", "crème brûlée", "Joaquín Peña",
		"хорошо", "καλό", "スマホケース", "غطاء هاتف", "café", "ÓTIMO"}
	for _, q := range pass {
		if rs := m.Judge(ex.Extract(get("/busca?q=" + escape(q)))); len(rs) != 0 {
			t.Errorf("%q refused: %v", q, rs)
		}
	}
	refuse := []string{"${jndi:x}", "a|b", "a;b", "<script>", "a`b", "a\\b", "a=b", "a\x01b", "a\xffb", "bom 😀", "mesa 2"}
	for _, q := range refuse {
		if rs := m.Judge(ex.Extract(get("/busca?q=" + escape(q)))); len(rs) == 0 {
			t.Errorf("%q passed", q)
		}
	}
	// A name without letter and space is not free text: a new letter class there is refused.
	n := learned(get("/item?id=12"), get("/item?id=7"))
	if rs := n.Judge(ex.Extract(get("/item?id=ab"))); codes(rs) != ReasonClass {
		t.Errorf("letters in a numeric name: %v", rs)
	}
}

func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// PMT-04: an enumeration needs strong evidence and never holds integers (fix A); an identifier-shaped first
// segment is a value, not a route (fix B). BK-PM11.
func TestFixesAB(t *testing.T) {
	var reqs []Request
	for i := 0; i < 60; i++ {
		reqs = append(reqs, get(fmt.Sprintf("/rel?fmt=%s&page=%d", []string{"pdf", "csv"}[i%2], i%3)))
	}
	m := learned(reqs...)
	if got := codes(m.Judge(ex.Extract(get("/rel?fmt=xml&page=1")))); got != ReasonEnumeration {
		t.Errorf("value outside a learned enumeration: %q", got)
	}
	if got := codes(m.Judge(ex.Extract(get("/rel?fmt=pdf&page=7")))); got != "" {
		t.Errorf("integers are never an enumeration: %q", got)
	}
	few := learned(reqs[:40]...)
	if got := codes(few.Judge(ex.Extract(get("/rel?fmt=xml&page=1")))); got != "" {
		t.Errorf("40 values are no enumeration: %q", got)
	}
	ids := learned(get("/12345/perfil"), get("/550e8400-e29b-41d4-a716-446655440000/perfil"))
	if got := codes(ids.Judge(ex.Extract(get("/987/perfil")))); got != "" {
		t.Errorf("numeric first segment is a value: %q", got)
	}
}

// PMT-05: anything above an inspection limit is refused and never learned (BK-PM6, ST-766).
func TestLimits(t *testing.T) {
	small := Extractor{Key: ex.Key, Limits: Limits{MaxBody: 64, MaxFields: 4, MaxSegments: 3, MaxName: 8, MaxParts: 2}}
	base := post("/f", "application/x-www-form-urlencoded", "a=1")
	m := New()
	m.Learn(small.Extract(base))
	gz := base
	gz.Headers = append([][2]string{{"content-encoding", "gzip"}}, base.Headers...)
	for name, r := range map[string]Request{
		"body":     post("/f", "application/x-www-form-urlencoded", "a="+strings.Repeat("1", 80)),
		"fields":   post("/f", "application/x-www-form-urlencoded", "a=1&a=2&a=3&a=4&a=5"),
		"segments": get("/a/b/c/d"),
		"name":     post("/f", "application/x-www-form-urlencoded", "abcdefghij=1"),
		"encoding": gz,
	} {
		s := small.Extract(r)
		if s.Limit != name {
			t.Errorf("%s: limit %q", name, s.Limit)
		}
		if rs := m.Judge(s); len(rs) == 0 || rs[0].Code != ReasonLimit {
			t.Errorf("%s: %v", name, rs)
		}
		if New().Learn(s) {
			t.Errorf("%s: learned a request above a limit", name)
		}
	}
	mp := post("/f", "multipart/form-data; boundary=X", "--X\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--X\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--X\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n3\r\n--X--\r\n")
	if s := (Extractor{Key: ex.Key, Limits: Limits{MaxBody: 1024, MaxFields: 10, MaxSegments: 3, MaxName: 8, MaxParts: 2}}).Extract(mp); s.Limit != "parts" {
		t.Errorf("parts: %q", s.Limit)
	}
}

// PMT-06: a body that does not decode, or is ambiguous, is refused and teaches nothing (BK-PM6).
func TestMalformed(t *testing.T) {
	m := learned(post("/api", "application/json", `{"a":1}`))
	for _, b := range []string{`{"a":1,"a":2}`, `{"a":1} x`, `{"a":`, strings.Repeat("[", 18) + strings.Repeat("]", 18)} {
		s := ex.Extract(post("/api", "application/json", b))
		if s.Invalid != "json" || !strings.Contains(codes(m.Judge(s)), ReasonMalformed) {
			t.Errorf("%q: invalid=%q", b, s.Invalid)
		}
	}
	if got := codes(m.Judge(ex.Extract(post("/api", "application/json", `[{"a":1}]`)))); got == "" {
		t.Error("a list where an object was learned passes")
	}
}

// PMT-07: the model file round-trips through the strict parser and judges the same (BK-PM12).
func TestModelFile(t *testing.T) {
	m := learned(get("/busca?q=cadeira+gamer"), post("/api", "application/json", `{"a":[1,2],"b":"x y"}`))
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []Request{get("/busca?q=sofa"), get("/busca?q=a|b"), post("/api", "application/json", `{"a":[1,2,3,4,5],"b":"z"}`)} {
		if a, b := codes(m.Judge(ex.Extract(r))), codes(back.Judge(ex.Extract(r))); a != b {
			t.Errorf("%s: %q vs %q", r.Path, a, b)
		}
	}
	if _, err := Parse([]byte(strings.Replace(string(raw), Format, "possessio-positive-model/3", 1))); err == nil {
		t.Error("another format accepted")
	}
	if _, err := Parse([]byte(`{"format":"` + Format + `","format":"x","sites":{}}`)); err == nil {
		t.Error("duplicate key accepted")
	}
	if Fingerprint(raw) == Fingerprint(append(raw, ' ')) {
		t.Error("fingerprint ignores bytes")
	}
}

// PMT-17: the key id names the key without revealing it, travels in the model file and changes its fingerprint; an
// old file without it still parses and matches no key (BK-PM13, ST-767).
func TestKeyID(t *testing.T) {
	a, b := ex.Key, []byte("fedcba9876543210fedcba9876543210")
	// valores esperados calculados fora do código: HMAC-SHA256(chave, "possessio-positive-key"), 8 bytes em hex
	if KeyID(a) != "3b54733f99cd15e9" || KeyID(b) != "721997496fed3dc2" || len(KeyID(a)) != 16 || !validKeyID(KeyID(a)) {
		t.Fatalf("key id: %q %q", KeyID(a), KeyID(b))
	}
	if strings.Contains(KeyID(a), hex.EncodeToString(a[:8])) {
		t.Error("key id shows the key")
	}
	m := learned(get("/busca?q=cadeira"))
	old, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	m.KeyID = KeyID(a)
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(raw) == Fingerprint(old) {
		t.Error("key id outside the fingerprint")
	}
	back, err := Parse(raw)
	if err != nil || back.KeyID != KeyID(a) || !back.KeyMatches(a) || back.KeyMatches(b) {
		t.Fatalf("round trip: %+v %v", back, err)
	}
	none, err := Parse([]byte(`{"format":"` + Format + `","sites":{}}`))
	if err != nil || none.KeyID != "" || none.KeyMatches(a) {
		t.Errorf("model without key id: %+v %v", none, err)
	}
	for _, bad := range []string{`"KEY"`, `"0123456789abcdeF"`, `"0123"`, `1`, `null`} {
		if _, err := Parse([]byte(`{"format":"` + Format + `","key_id":` + bad + `,"sites":{}}`)); err == nil {
			t.Errorf("key_id %s accepted", bad)
		}
	}
}

// PMT-08: verdict lines name only parameters the model learned (BK-PM3, ST-764).
func TestVerdictLine(t *testing.T) {
	m := learned(get("/busca?q=mesa"))
	l := VerdictLine("r1", false, m.Judge(ex.Extract(get("/busca?q=mesa&CPF12345678900=1"))))
	if strings.Contains(l, "CPF") || !strings.Contains(l, "reason=unknown_name") || !strings.Contains(l, "would-refuse") {
		t.Fatalf("%s", l)
	}
	l = VerdictLine("r2", true, m.Judge(ex.Extract(get("/busca?q=a|b"))))
	if !strings.Contains(l, `name="q"`) || !strings.Contains(l, "positive=refused") {
		t.Fatalf("%s", l)
	}
	if tx, ok := ParseVerdictLine(l); !ok || tx != "r2" {
		t.Fatalf("parse: %q %v", tx, ok)
	}
}

var t0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func window(allowed, would, sources int) *Window {
	w := NewWindow()
	for i := 0; i < allowed; i++ {
		id := fmt.Sprintf("r%d", i)
		w.AddAccess(id, fmt.Sprintf("10.0.%d.%d", i%sources/250, i%sources%250), true)
		if i < would {
			w.AddWould(id)
		}
	}
	return w
}

// PMT-09: readiness in the mould of the WAF, with no automatic demotion and no promotion by expiry (BK-PM9).
func TestEvaluate(t *testing.T) {
	p := DefaultPolicy()
	obs := State{Mode: ModeObserve, Model: "m1", ObserveSince: t0}
	for _, c := range []struct {
		name   string
		s      State
		model  string
		w      *Window
		now    time.Time
		action Action
		why    Why
	}{
		{"ready", obs, "m1", window(20000, 10, 100), t0.Add(73 * time.Hour), ActionPromote, WhyReady},
		{"too early", obs, "m1", window(20000, 0, 100), t0.Add(71 * time.Hour), ActionStay, WhyTooEarly},
		{"too few", obs, "m1", window(5000, 0, 100), t0.Add(80 * time.Hour), ActionStay, WhyTooFewRequests},
		{"one source", obs, "m1", window(20000, 0, 1), t0.Add(80 * time.Hour), ActionStay, WhyTooFewSources},
		{"false refusals", obs, "m1", window(20000, 200, 100), t0.Add(80 * time.Hour), ActionStay, WhyFalseRefusals},
		{"new model", obs, "m2", window(20000, 0, 100), t0.Add(80 * time.Hour), ActionRestart, WhyModelChanged},
		{"never observed", State{Mode: ModeObserve, Model: "m1"}, "m1", window(20000, 0, 100), t0, ActionRestart, WhyNeverObserved},
		{"held", State{Mode: ModeObserve, Model: "m1", ObserveSince: t0, HoldUntil: t0.Add(100 * time.Hour)}, "m1", window(20000, 0, 100), t0.Add(80 * time.Hour), ActionStay, WhyHeld},
		{"enforce flood", State{Mode: ModeEnforce, Model: "m1", ObserveSince: t0}, "m1", window(20000, 20000, 100), t0.Add(900 * time.Hour), ActionStay, WhyEnforcing},
		{"learning", obs, "", window(0, 0, 1), t0, ActionStay, WhyLearning},
		{"long observation", obs, "m1", window(20000, 200, 100), t0.Add(31 * 24 * time.Hour), ActionStay, WhyFalseRefusals},
	} {
		d := Evaluate(p, c.s, c.model, c.w, c.now)
		if d.Action != c.action || d.Reason != c.why {
			t.Errorf("%s: %s %s, want %s %s", c.name, d.Action, d.Reason, c.action, c.why)
		}
		if c.name == "enforce flood" && !d.Alarm || c.name == "long observation" && !d.Alarm {
			t.Errorf("%s: no alarm", c.name)
		}
	}
	bad := p
	bad.MinObserve = time.Hour
	if d := Evaluate(bad, obs, "m1", window(20000, 0, 100), t0.Add(80*time.Hour)); d.Reason != WhyInvalidPolicy || d.Action != ActionStay {
		t.Errorf("loose policy: %+v", d)
	}
	for _, f := range []func(*Policy){
		func(p *Policy) { p.MinRequests = 10 }, func(p *Policy) { p.MinSources = 2 },
		func(p *Policy) { p.MaxFalseRefusalRate = 0.05 }, func(p *Policy) { p.SourceCap = 0.5 },
		func(p *Policy) { p.MinLearnedRequests = 10 }, func(p *Policy) { p.MaxLearnedShare = 1 },
	} {
		q := DefaultPolicy()
		f(&q)
		if q.Validate() == nil {
			t.Errorf("loose policy accepted: %+v", q)
		}
	}
}

// PMT-10: never blocks without a recorded observation of this very model (BK-PM8, ST-767).
func TestCanBlock(t *testing.T) {
	p := DefaultPolicy()
	now := t0.Add(100 * time.Hour)
	for _, c := range []struct {
		s     State
		model string
		want  bool
	}{
		{State{Mode: ModeEnforce, Model: "m1", ObserveSince: t0}, "m1", true},
		{State{Mode: ModeEnforce, Model: "m1"}, "m1", false},
		{State{Mode: ModeEnforce, Model: "m1", ObserveSince: t0}, "m2", false},
		{State{Mode: ModeEnforce, Model: "m1", ObserveSince: now.Add(-time.Hour)}, "m1", false},
		{State{Mode: ModeObserve, Model: "m1", ObserveSince: t0}, "m1", false},
		{State{Mode: ModeEnforce, ObserveSince: t0}, "", false},
	} {
		if got := CanBlock(p, c.s, c.model, now); got != c.want {
			t.Errorf("%+v %s: %t", c.s, c.model, got)
		}
	}
}

// PMT-11: a model learned from too little, or mostly from one source, is refused (BK-PM4, BK-PM5, ST-760).
func TestLearnerFinish(t *testing.T) {
	p := DefaultPolicy()
	l := NewLearner()
	for i := 0; i < 20000; i++ {
		l.Add(ex.Extract(get("/busca?q=mesa")), fmt.Sprintf("s%d", i%100))
	}
	if _, err := l.Finish(p); err != nil {
		t.Fatal(err)
	}
	one := NewLearner()
	for i := 0; i < 20000; i++ {
		src := fmt.Sprintf("s%d", i%100)
		if i%2 == 0 {
			src = "dominant"
		}
		one.Add(ex.Extract(get("/busca?q=mesa")), src)
	}
	if _, err := one.Finish(p); err == nil {
		t.Error("one source gave half of the model")
	}
	few := NewLearner()
	few.Add(ex.Extract(get("/busca?q=mesa")), "a")
	if _, err := few.Finish(p); err == nil {
		t.Error("model from one request")
	}
	if few.Add(ex.Extract(get("/a/%zz")), "a") {
		t.Error("a request that does not decode taught")
	}
}

// Uma contagem acima de 2^31 − 1 no arquivo do modelo ou na linha de aprendizado é recusada, não truncada numa
// plataforma de 32 bits (CodeQL go/incorrect-integer-conversion); o teto exato ainda passa.
func TestCountsOutOfRangeRefused(t *testing.T) {
	m := learned(post("/api", "application/json", `{"a":[1,2],"b":"x y"}`))
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"learned", "max_fields", "max_len"} {
		re := regexp.MustCompile(`"` + field + `":\d+`)
		if !re.Match(raw) {
			t.Fatalf("o modelo não tem %s: %s", field, raw)
		}
		over := re.ReplaceAll(raw, []byte(`"`+field+`":2147483648`))
		if _, err := Parse(over); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("%s acima do teto: %v", field, err)
		}
		at := re.ReplaceAll(raw, []byte(`"`+field+`":2147483647`))
		if _, err := Parse(at); err != nil {
			t.Errorf("%s no teto: %v", field, err)
		}
	}

	s := ex.Extract(post("/login", "application/x-www-form-urlencoded", "user=ana&pass=x"))
	line, ok := ShapeLine("req-2", s)
	if !ok {
		t.Fatal("no line")
	}
	re := regexp.MustCompile(`"fields":\d+`)
	if !re.MatchString(line) {
		t.Fatalf("a linha não tem fields: %s", line)
	}
	if _, _, ok := ParseShapeLine(re.ReplaceAllString(line, `"fields":2147483648`)); ok {
		t.Error("linha com fields acima do teto aceita")
	}
	if _, back, ok := ParseShapeLine(re.ReplaceAllString(line, `"fields":2147483647`)); !ok || back.Fields != 2147483647 {
		t.Errorf("linha com fields no teto: %v %d", ok, back.Fields)
	}
}
