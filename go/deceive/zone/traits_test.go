// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// BK-AID01; ST-820
func TestParseDecoy(t *testing.T) {
	for in, want := range map[string]Decoy{
		"link;same=1":       {Kind: "link", Same: true},
		"comment;same=0":    {Kind: "comment"},
		"field;same=1":      {Kind: "field", Same: true},
		"credential;same=0": {Kind: "credential"},
	} {
		got, ok := ParseDecoy(in)
		if !ok || got != want {
			t.Fatalf("%q: %+v %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "link", "link;same=2", "script;same=1", "LINK;same=1", "link;same=1;x=2", "link; same=1",
		"link;same=1\r\nx", strings.Repeat("a", 100)} {
		if _, ok := ParseDecoy(in); ok {
			t.Fatalf("%q aceito", in)
		}
	}
}

// BK-AID02; ST-821, ST-823
func TestToolFamilyIsAClosedLabel(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0; +https://openai.com/bot)": "openai-agent",
		"Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)":                                     "anthropic-agent",
		"Mozilla/5.0 (compatible; ClaudeBot/1.0)":                                                                   "anthropic-agent",
		"Mozilla/5.0 (compatible; Perplexity-User/1.0)":                                                             "perplexity-agent",
		"Mozilla/5.0 (Windows NT 10.0) HeadlessChrome/146.0.0.0 Safari/537.36":                                      "headless-browser",
		"python-httpx/0.28.1":            "python-http",
		"python-requests/2.32.3":         "python-http",
		"aiohttp/3.10":                   "python-http",
		"node-fetch/1.0":                 "node-http",
		"undici":                         "node-http",
		"axios/1.7.9":                    "node-http",
		"Go-http-client/2.0":             "go-http",
		"curl/8.11.0":                    "curl",
		"Mozilla/5.0 (Macintosh) Safari": "",
		"":                               "",
		"<script>alert(1)</script>":      "",
	} {
		if got := toolFamily(ua); got != want {
			t.Fatalf("%q: %q, quer %q", ua, got, want)
		}
	}
	for _, l := range toolLabels() {
		if len(l) > 64 || strings.ContainsAny(l, " \"<>") {
			t.Fatalf("rótulo fora do formato: %q", l)
		}
	}
}

// BK-AID03; ST-822
func TestSecretMask(t *testing.T) {
	for _, c := range []struct {
		target, body string
		want         bool
	}{
		{"/v1/login", `{"user":"a","password":"***"}`, true},
		{"/v1/login", `{"token":"[REDACTED]"}`, true},
		{"/v1/x?key=%3Credacted%3E", "", true},
		{"/v1/x?key=<redacted>", "", true},
		{"/v1/login", `{"user":"a","password":"segredo"}`, false},
		{"/v1/x?q=a*b", "", false},
	} {
		if got := secretMasked(c.target, []byte(c.body)); got != c.want {
			t.Fatalf("%s %s: %v", c.target, c.body, got)
		}
	}
}

type captured struct {
	mu  sync.Mutex
	all []Indicator
}

func (c *captured) Emit(i Indicator) { c.mu.Lock(); c.all = append(c.all, i); c.mu.Unlock() }

func (c *captured) last() Indicator { c.mu.Lock(); defer c.mu.Unlock(); return c.all[len(c.all)-1] }

func traitsZone(t *testing.T, sink IndicatorSink) *Zone {
	th := DefaultStageThresholds()
	th.BaseLatency = time.Millisecond
	ck := &fixedClock{now: t0}
	return NewZone(testSchema(t), key, th, DefaultReservedRanges(), nil, NewCostBreaker(1e4, 1e5, 1e6, ck), NewMetrics(), sink, ck, "/v1")
}

// BK-AID01, BK-AID02, BK-AID04; ST-820, ST-821
func TestIndicatorCarriesDecoyAndTool(t *testing.T) {
	c := &captured{}
	z := traitsZone(t, c)
	z.Handle(ZoneRequest{SessionID: "sess-AAAAAAAAAAAAAAAAAAAAAA", Source: "s", Method: "GET", PathAndQuery: "/v1/customers",
		UserAgent: "Mozilla/5.0 (compatible; ChatGPT-User/1.0)", Decoy: "credential;same=0", Body: []byte(`{"password":"[REDACTED]"}`)})
	i := c.last()
	if i.Tool != "openai-agent" || i.Decoy != "credential" || i.DecoySame == nil || *i.DecoySame || !i.SecretMask || i.SourceClass != LLMAgentClass {
		t.Fatalf("%+v", i)
	}
	// sem nada disso, o indicador fica como era
	z.Handle(ZoneRequest{SessionID: "sess-BBBBBBBBBBBBBBBBBBBBBB", Source: "s", Method: "GET", PathAndQuery: "/v1/customers", Decoy: "lixo"})
	i = c.last()
	if i.Tool != "" || i.Decoy != "" || i.DecoySame != nil || i.SecretMask || i.SourceClass != AutomatedClass {
		t.Fatalf("%+v", i)
	}
}

// BK-AID04; ST-824
func TestIndicatorJSONOnlyAddsFieldsWhenPresent(t *testing.T) {
	var w bytes.Buffer
	no := false
	NewJSONLinesSink(&w).Emit(Indicator{At: t0, Session: "s", Path: "/v1/x", SourceClass: LLMAgentClass, Tool: "curl", SecretMask: true, Decoy: "link", DecoySame: &no})
	want := `{"at":"2026-11-01T12:00:00Z","session":"s","ja4":null,"technique":null,"path":"/v1/x","intervalMs":0,"sourceClass":"llm_agent","tool":"curl","secretMask":true,"decoy":"link","decoySame":false}` + "\n"
	if w.String() != want {
		t.Fatalf("%s", w.String())
	}
}

type memRecorder struct {
	mu   sync.Mutex
	body []byte
}

func (m *memRecorder) Record(_ string, req RecordedRequest, _ FakeResponse) {
	m.mu.Lock()
	m.body = req.Body
	m.mu.Unlock()
}

// BK-AID04; ST-820, ST-822
func TestServerPassesDecoyToolAndBody(t *testing.T) {
	c := &captured{}
	rec := &memRecorder{}
	s, err := StartRecording("127.0.0.1:0", traitsZone(t, c), NewCapacityLimiter(10, 10), time.Sleep, rec, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	req, _ := http.NewRequest("POST", "http://"+s.Addr()+"/v1/customers", strings.NewReader(`{"password":"***"}`))
	req.Header.Set(SessionHeader, "sess-CCCCCCCCCCCCCCCCCCCCCC")
	req.Header.Set(SourceHeader, "opaque-source")
	req.Header.Set(DecoyHeader, "field;same=1")
	req.Header.Set("user-agent", "python-httpx/0.28.1")
	resp, err := (&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	i := c.last()
	if i.Tool != "python-http" || i.Decoy != "field" || i.DecoySame == nil || !*i.DecoySame || !i.SecretMask {
		t.Fatalf("%+v", i)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if string(rec.body) != `{"password":"***"}` {
		t.Fatalf("gravador perdeu o corpo: %q", rec.body)
	}
}

// BK-AID03: quem manda o corpo devagar não segura a leitura além do tempo-limite.
func TestSlowBodyIsCutByTheReadTimeout(t *testing.T) {
	old := readTimeout
	readTimeout = 300 * time.Millisecond
	t.Cleanup(func() { readTimeout = old })
	s, err := Start("127.0.0.1:0", traitsZone(t, &captured{}), NewCapacityLimiter(10, 10), func(time.Duration) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	start := time.Now()
	_, _ = c.Write([]byte("POST /v1/customers HTTP/1.1\r\nHost: z\r\n" + SessionHeader + ": sess-DDDDDDDDDDDDDDDDDDDDDD\r\nContent-Length: 1000\r\n\r\n{\"a\":"))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(c) // a zona responde ou fecha; o que importa é quando
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("a leitura do corpo segurou %v", el)
	}
}
