// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pcontext"
	"possessiosec.com/possessio/go/server"
)

const (
	issuer   = "https://gate.internal"
	audience = "legado"
	origin   = "https://app.example.com"
)

// fixture é um gate (assinante da marca), um relay e uma aplicação que devolve o que recebeu.
type fixture struct {
	t      *testing.T
	now    time.Time
	signer *server.ContextSigner
	relay  *Handler
	logs   *bytes.Buffer
	mu     sync.Mutex
	seen   []*http.Request
	bodies []string
	rec    *Observation
}

func newFixture(t *testing.T, mode string, bodyLimit ...int64) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Unix(1_800_000_000, 0), logs: &bytes.Buffer{}}
	clock := server.Clock(func() time.Time { return f.now })
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := server.AssertionKey{Kid: "k1", Priv: priv}
	f.signer = &server.ContextSigner{Key: key, Issuer: issuer, Lifetime: 30 * time.Second, Clock: clock}
	jwks := key.PublicJWKS()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.seen = append(f.seen, r.Clone(r.Context()))
		f.bodies = append(f.bodies, string(b))
		f.mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(app.Close)
	up, _ := url.Parse(app.URL)
	f.rec, _, err = OpenObservation(t.TempDir()+"/obs.json", Identity{audience, issuer, origin}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	var limit int64
	if len(bodyLimit) > 0 {
		limit = bodyLimit[0]
	}
	f.relay, err = New(Config{BodyLimit: limit,
		Verifier: &pcontext.Verifier{Keys: server.NewJwksResolver(func() (string, error) { return jwks, nil }, time.Minute, clock),
			Issuer: issuer, Audience: audience, Clock: clock, Replay: server.NewMemoryReplayCache(clock)},
		Origin: origin, Upstream: up, Mode: mode, Log: log.New(f.logs, "", 0), Record: f.rec, Clock: f.now0,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) now0() time.Time { return f.now }

// mark é a marca que o gate emitiria para o pedido (bh e hq do gate, via BindingDigest).
func (f *fixture) mark(method, path, query, body string, mut func(*server.ContextClaims)) string {
	f.t.Helper()
	bh := server.BindingDigest([]byte(body))
	hq := server.BindingDigest([]byte(query))
	c := server.ContextClaims{Aud: audience, Mode: "enforce", HTM: method, HTU: origin + path, RID: "r1", BH: &bh, HQ: &hq}
	if mut != nil {
		mut(&c)
	}
	jws, err := f.signer.Sign(c)
	if err != nil {
		f.t.Fatal(err)
	}
	return jws
}

func (f *fixture) do(method, target, body string, hdr map[string]string) *httptest.ResponseRecorder {
	f.t.Helper()
	var rd io.Reader = http.NoBody
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "http://app.internal"+target, rd)
	r.Host = "app.internal"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.relay.ServeHTTP(w, r)
	return w
}

func (f *fixture) reasons() []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(f.logs.String()), "\n") {
		if l == "" {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			f.t.Fatalf("linha de log não é JSON: %q", l)
		}
		r, _ := e["reason"].(string)
		out = append(out, e["outcome"].(string)+":"+r)
	}
	return out
}

// RY-T01 (ST-771, ST-775; BK-RY13, BK-RY14, BK-RY32): tráfego normal com marca do gate passa, e a marca não chega à aplicação.
func TestNormalTrafficPassesAndTheMarkIsStripped(t *testing.T) {
	f := newFixture(t, Block)
	cases := []struct{ method, path, query, body string }{
		{"GET", "/", "", ""},
		{"GET", "/busca", "q=%C3%A7%C3%A3o&n=1", ""},
		{"POST", "/form", "", "a=1&b=2"},
		{"POST", "/api", "", `{"valor":10}`},
		{"PUT", "/api/1", "", `{"valor":11}`},
		{"DELETE", "/api/1", "", ""},
		{"GET", "/painel", "", ""},
	}
	for _, c := range cases {
		target := c.path
		if c.query != "" {
			target += "?" + c.query
		}
		w := f.do(c.method, target, c.body, map[string]string{"Possessio-Context": f.mark(c.method, c.path, c.query, c.body, nil),
			"Cookie": "s=1", "X-Forwarded-For": "203.0.113.7"})
		if w.Code != 200 {
			t.Fatalf("%s %s: %d", c.method, target, w.Code)
		}
	}
	if len(f.seen) != 7 {
		t.Fatalf("aplicação viu %d pedidos", len(f.seen))
	}
	for i, r := range f.seen {
		if r.Header.Get("Possessio-Context") != "" {
			t.Fatalf("pedido %d chegou com a marca", i)
		}
		if r.Host != "app.internal" || r.Header.Get("X-Forwarded-For") != "203.0.113.7" || r.Header.Get("Cookie") != "s=1" {
			t.Fatalf("pedido %d: Host %q XFF %q Cookie %q", i, r.Host, r.Header.Get("X-Forwarded-For"), r.Header.Get("Cookie"))
		}
	}
	if f.bodies[3] != `{"valor":10}` {
		t.Fatalf("corpo repassado: %q", f.bodies[3])
	}
	if p, r := f.relay.Counts(); p != 7 || r != 0 {
		t.Fatalf("contagem %d/%d", p, r)
	}
}

// RY-T02 (ST-771, ST-772, ST-773; BK-RY10, BK-RY11, BK-RY12, BK-RY13, BK-RY20, BK-RY22, BK-RY31, BK-RY33): o que um Envoy tomado consegue fazer sem a chave é recusado em block, com o motivo no log.
func TestTakenEdgeIsRefusedInBlock(t *testing.T) {
	f := newFixture(t, Block)
	used := f.mark("GET", "/a", "", "", nil)
	if w := f.do("GET", "/a", "", map[string]string{"Possessio-Context": used}); w.Code != 200 {
		t.Fatalf("primeiro uso: %d", w.Code)
	}
	failed := f.mark("GET", "/a", "", "", func(c *server.ContextClaims) { c.ChecksFailed = true; c.Mode = "monitor" })
	noBinding := f.mark("POST", "/a", "", "x=1", func(c *server.ContextClaims) { c.BH, c.HQ = nil, nil })
	noBH := f.mark("POST", "/a", "", "x=1", func(c *server.ContextClaims) { c.BH = nil })
	other := f.mark("GET", "/a", "", "", func(c *server.ContextClaims) { c.Aud = "outra" })
	cases := []struct {
		name, method, target, body, mark, want string
	}{
		{"sem marca", "GET", "/a", "", "", "MISSING"},
		{"marca já usada", "GET", "/a", "", used, "JTI"},
		{"outro método", "POST", "/a", "", f.mark("GET", "/a", "", "", nil), "HTM"},
		{"outro caminho", "GET", "/b", "", f.mark("GET", "/a", "", "", nil), "HTU"},
		{"query trocada", "GET", "/a?valor=9999", "", f.mark("GET", "/a", "valor=10", "", nil), "HQ"},
		{"corpo trocado", "POST", "/a", "valor=9999", f.mark("POST", "/a", "", "valor=10", nil), "BH"},
		{"checks failed (rota em monitor)", "GET", "/a", "", failed, "CHECKS"},
		{"gate sem bh e hq", "POST", "/a", "x=1", noBinding, "HQ"},
		{"corpo que o gate não viu inteiro", "POST", "/a", "x=1", noBH, "BH"},
		{"outra aplicação", "GET", "/a", "", other, "AUDIENCE"},
		{"marca forjada", "GET", "/a", "", forge(t, f.now, "GET", origin+"/a"), "UNKNOWN_KEY"},
	}
	for _, c := range cases {
		hdr := map[string]string{}
		if c.mark != "" {
			hdr["Possessio-Context"] = c.mark
		}
		f.logs.Reset()
		w := f.do(c.method, c.target, c.body, hdr)
		got := f.reasons()
		if w.Code != 403 || len(got) != 1 || got[0] != "refused:"+c.want {
			t.Fatalf("%s: HTTP %d, log %v, queria refused:%s", c.name, w.Code, got, c.want)
		}
		if strings.Contains(w.Body.String(), c.want) {
			t.Fatalf("%s: o motivo vazou na resposta", c.name)
		}
	}
	if len(f.seen) != 1 {
		t.Fatalf("a aplicação viu %d pedidos; só o primeiro devia passar", len(f.seen))
	}
}

// RY-T03 (ST-772; BK-RY13): marca velha e marca do futuro.
func TestExpiredAndFutureMarks(t *testing.T) {
	f := newFixture(t, Block)
	old := f.mark("GET", "/a", "", "", nil)
	f.now = f.now.Add(36 * time.Second)
	if w := f.do("GET", "/a", "", map[string]string{"Possessio-Context": old}); w.Code != 403 || f.reasons()[0] != "refused:EXPIRED" {
		t.Fatalf("marca velha: %d %v", w.Code, f.reasons())
	}
	future := f.mark("GET", "/a", "", "", nil)
	f.now = f.now.Add(-20 * time.Second)
	f.logs.Reset()
	if w := f.do("GET", "/a", "", map[string]string{"Possessio-Context": future}); w.Code != 403 || f.reasons()[0] != "refused:NOT_YET_VALID" {
		t.Fatalf("marca do futuro: %d %v", w.Code, f.reasons())
	}
}

// RY-T04 (ST-775; BK-RY14): duas marcas, ou uma segunda escondida sob outra grafia, são MULTIPLE; uma grafia alternativa sozinha é
// conferida como a canônica e também nunca chega à aplicação.
func TestAlternateSpellingsAreCheckedAndStripped(t *testing.T) {
	f := newFixture(t, Block)
	r := httptest.NewRequest("GET", "http://app.internal/a", http.NoBody)
	r.Header.Set("Possessio-Context", f.mark("GET", "/a", "", "", nil))
	r.Header["Possessio_context"] = []string{f.mark("GET", "/a", "", "", nil)}
	w := httptest.NewRecorder()
	f.relay.ServeHTTP(w, r)
	if w.Code != 403 || f.reasons()[0] != "refused:MULTIPLE" {
		t.Fatalf("duas grafias: %d %v", w.Code, f.reasons())
	}
	r = httptest.NewRequest("GET", "http://app.internal/a", http.NoBody)
	r.Header["Possessio_Context"] = []string{f.mark("GET", "/a", "", "", nil)}
	w = httptest.NewRecorder()
	f.relay.ServeHTTP(w, r)
	if w.Code != 200 || len(f.seen) != 1 {
		t.Fatalf("grafia com _: %d", w.Code)
	}
	for k := range f.seen[0].Header {
		if isMark(k) {
			t.Fatalf("a aplicação recebeu %s", k)
		}
	}
}

// RY-T05 (ST-772; BK-RY12, BK-RY20): corpo acima do limite não tem bh e é recusado em block sem ler o corpo inteiro,
// com 413 como nas outras camadas (BK-UL01).
func TestBodyOverLimit(t *testing.T) {
	f := newFixture(t, Block)
	big := strings.Repeat("a", DefaultBodyLimit+1)
	w := f.do("POST", "/up", big, map[string]string{"Possessio-Context": f.mark("POST", "/up", "", big, nil)})
	if w.Code != 413 || f.reasons()[0] != "refused:BH" {
		t.Fatalf("corpo grande em block: %d %v", w.Code, f.reasons())
	}
	o := newFixture(t, Observe)
	w = o.do("POST", "/up", big, map[string]string{"Possessio-Context": o.mark("POST", "/up", "", big, nil)})
	if w.Code != 200 || len(o.bodies) != 1 || o.bodies[0] != big || o.reasons()[0] != "would-refuse:BH" {
		t.Fatalf("corpo grande em observe: %d, %d bytes, %v", w.Code, len(o.bodies), o.reasons())
	}
}

// BK-UL01: com o limite da aplicação em 256 KiB (-body-limit, escrito pelo apps.sh), o corpo de exatamente o limite
// passa com a marca, e limite+1 é 413 em block.
func TestBodyLimitPerApplication(t *testing.T) {
	const limit = 256 << 10
	f := newFixture(t, Block, limit)
	at := strings.Repeat("a", limit)
	if w := f.do("POST", "/up", at, map[string]string{"Possessio-Context": f.mark("POST", "/up", "", at, nil)}); w.Code != 200 || len(f.bodies) != 1 || len(f.bodies[0]) != limit {
		t.Fatalf("256 KiB: %d %v", w.Code, f.reasons())
	}
	over := at + "a"
	if w := f.do("POST", "/up", over, map[string]string{"Possessio-Context": f.mark("POST", "/up", "", over, nil)}); w.Code != 413 || len(f.bodies) != 1 {
		t.Fatalf("256 KiB+1: %d %v", w.Code, f.reasons())
	}
}

// RY-T06 (ST-774; BK-RY20, BK-RY21): observe repassa tudo, registra o que recusaria, e o registro sobrevive ao arquivo.
func TestObserveForwardsAndRecords(t *testing.T) {
	f := newFixture(t, Observe)
	f.do("GET", "/a", "", map[string]string{"Possessio-Context": f.mark("GET", "/a", "", "", nil)})
	f.do("GET", "/a", "", nil)
	f.do("GET", "/a?x=2", "", map[string]string{"Possessio-Context": f.mark("GET", "/a", "x=1", "", nil)})
	if len(f.seen) != 3 {
		t.Fatalf("observe repassou %d de 3", len(f.seen))
	}
	for _, r := range f.seen {
		if r.Header.Get("Possessio-Context") != "" {
			t.Fatal("observe repassou a marca")
		}
	}
	if err := f.rec.Flush(); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRecord(f.rec.path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Passed != 1 || got.WouldRefuse["MISSING"] != 1 || got.WouldRefuse["HQ"] != 1 || got.Identity != (Identity{audience, issuer, origin}) {
		t.Fatalf("registro: %+v", got)
	}
}

func TestNewRefusesBadConfig(t *testing.T) {
	f := newFixture(t, Block)
	base := f.relay.cfg
	for name, mut := range map[string]func(*Config){
		"modo":            func(c *Config) { c.Mode = "enforce" },
		"origem http":     func(c *Config) { c.Origin = "http://app.example.com" },
		"origem caminho":  func(c *Config) { c.Origin = "https://app.example.com/x" },
		"destino caminho": func(c *Config) { c.Upstream = &url.URL{Scheme: "http", Host: "a:1", Path: "/x"} },
		"destino ftp":     func(c *Config) { c.Upstream = &url.URL{Scheme: "ftp", Host: "a:1"} },
		"sem verificador": func(c *Config) { c.Verifier = nil },
	} {
		c := base
		mut(&c)
		if _, err := New(c); err == nil {
			t.Fatalf("%s: aceito", name)
		}
	}
}

// forge assina com outra chave, de mesmo kid: o que um atacante sem a chave do gate consegue.
func forge(t *testing.T, now time.Time, method, htu string) string {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s := server.ContextSigner{Key: server.AssertionKey{Kid: "outra", Priv: priv}, Issuer: issuer, Lifetime: 30 * time.Second,
		Clock: func() time.Time { return now }}
	q := server.BindingDigest(nil)
	jws, err := s.Sign(server.ContextClaims{Aud: audience, Mode: "enforce", HTM: method, HTU: htu, RID: "r", BH: &q, HQ: &q})
	if err != nil {
		t.Fatal(err)
	}
	return jws
}
