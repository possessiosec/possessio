// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/deceive"
	"possessiosec.com/possessio/go/deceive/schema"
	"possessiosec.com/possessio/go/telemetry"
)

const sessA = "sess-AAAAAAAAAAAAAAAAAAAAAA"

func testMaze(t *testing.T, ck Clock) *Maze {
	t.Helper()
	return NewMaze(key, DefaultMazeConfig(), testSchema(t), ck)
}

var reHref = regexp.MustCompile(`href="([^"]+)"`)

func hrefs(body string) []string {
	var out []string
	for _, m := range reHref.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

type jsonPage struct {
	Title    string `json:"title"`
	Series   string `json:"series"`
	Sections []struct {
		Heading    string   `json:"heading"`
		Paragraphs []string `json:"paragraphs"`
	} `json:"sections"`
	Related []struct{ Title, Href, Summary string } `json:"related"`
	SeeAlso []struct{ Title, Href string }          `json:"seeAlso"`
}

func decodePage(t *testing.T, b []byte) jsonPage {
	t.Helper()
	var p jsonPage
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return p
}

// TestMazeDeterministicAndSessionBound (BK-Z33, BK-V22): a mesma página volta igual; outra sessão entra por outra porta.
func TestMazeDeterministicAndSessionBound(t *testing.T) {
	m := testMaze(t, &fixedClock{t0})
	entry := m.EntryPath(sessA)
	a := m.Serve(sessA, "/kb", false, 0)
	b := m.Serve(sessA, entry, false, 0)
	if string(a.Response.Body) != string(b.Response.Body) || a.Response.Status != 200 || !a.Page {
		t.Fatalf("root differs from entry path")
	}
	again := m.Serve(sessA, entry, true, 0)
	if string(again.Response.Body) != string(m.Serve(sessA, entry, true, 0).Response.Body) {
		t.Fatal("html not deterministic")
	}
	if m.EntryPath("sess-BBBBBBBBBBBBBBBBBBBBBB") == entry {
		t.Fatal("two sessions share the entry")
	}
	// a página só depende do token: o slug é enfeite
	i := strings.LastIndexByte(entry, '-')
	if p := m.Serve(sessA, "/kb/anything"+entry[i:], false, 0); string(p.Response.Body) != string(a.Response.Body) {
		t.Fatal("slug changed the page")
	}
}

// TestMazeIsEndlessAndCoherent: 400 páginas visitadas em largura, todas novas, o nível sempre sobe, todo link abre,
// o título do link é o título da página, e o tema se mantém na maior parte dos passos.
func TestMazeIsEndlessAndCoherent(t *testing.T) {
	m := testMaze(t, &fixedClock{t0})
	queue := []string{m.EntryPath(sessA)}
	seen := map[string]bool{}
	maxDepth := 0
	for len(queue) > 0 && len(seen) < 400 {
		path := queue[0]
		queue = queue[1:]
		if seen[path] {
			continue
		}
		seen[path] = true
		pg := m.Serve(sessA, path, false, 0)
		if pg.Response.Status != 200 || !pg.Page {
			t.Fatalf("%s: %d", path, pg.Response.Status)
		}
		maxDepth = max(maxDepth, pg.Depth)
		p := decodePage(t, pg.Response.Body)
		if len(p.Related) < 5 || len(p.Related) > 9 || len(p.SeeAlso) != 3 || len(p.Sections) < 3 {
			t.Fatalf("shape: %d related, %d see, %d sections", len(p.Related), len(p.SeeAlso), len(p.Sections))
		}
		for _, l := range p.Related {
			child := decodePage(t, m.Serve(sessA, l.Href, false, 0).Response.Body)
			if child.Title != l.Title {
				t.Fatalf("link title %q, page title %q", l.Title, child.Title)
			}
			queue = append(queue, l.Href)
		}
	}
	if len(seen) < 400 || maxDepth < 2 {
		t.Fatalf("visited %d, depth %d", len(seen), maxDepth)
	}
	same, total := 0, 0
	n := m.root(sessA)
	for i := range 2000 {
		c := m.child(n, "child", i%7)
		if c.ptopic != n.topic || c.depth != n.depth+1 {
			t.Fatalf("child does not carry its parent: %+v -> %+v", n, c)
		}
		if strings.Contains(strings.ToLower(m.title(c)), m.topics[c.topic]) == false {
			t.Fatalf("title %q lacks its topic %q", m.title(c), m.topics[c.topic])
		}
		if c.topic == n.topic {
			same++
		}
		total++
		n = c
	}
	if ratio := float64(same) / float64(total); ratio < 0.5 || ratio > 0.7 {
		t.Fatalf("children stay on topic %.2f of the time", ratio)
	}
}

// TestMazeTokenForgeryAndGateCheck (BK-Z39, ST-682): token adulterado é 404; o gate reconhece um token válido sem estado.
func TestMazeTokenForgeryAndGateCheck(t *testing.T) {
	m := testMaze(t, &fixedClock{t0})
	entry := m.EntryPath(sessA)
	tok := entry[strings.LastIndexByte(entry, '-')+1:]
	if len(tok) != tokenChars || !MazeTokenIn(key, "GET "+entry+"?x=1") {
		t.Fatalf("token %q", tok)
	}
	bad := tok[:10] + string("abcdefg"[(strings.IndexByte("abcdefg", tok[10])+1)%7]) + tok[11:]
	if bad == tok {
		bad = tok[:10] + "z" + tok[11:]
	}
	if p := m.Serve(sessA, "/kb/x-"+bad, false, 0); p.Response.Status != 404 || p.Page {
		t.Fatalf("forged token served: %d", p.Response.Status)
	}
	if MazeTokenIn(key, "/kb/x-"+bad) || MazeTokenIn([]byte("another-key-0123456789abcdef!!!!"), entry) {
		t.Fatal("forged token or other key accepted")
	}
	for _, p := range []string{"/kb/a/b", "/kb/" + strings.Repeat("a", 34), "/kbx"} {
		if pg := m.Serve(sessA, p, false, 0); pg.Page {
			t.Fatalf("%s served a page", p)
		}
	}
}

// TestMazeUnreachableForCrawlersAndHumans (BK-Z37, BK-Z38, ST-680): robots.txt fecha o prefixo, tudo leva noindex, todo link
// é nofollow e a porta de entrada no 404 HTML fica fora da tela e da árvore de acessibilidade.
func TestMazeUnreachableForCrawlersAndHumans(t *testing.T) {
	m := testMaze(t, &fixedClock{t0})
	robots := m.Serve(sessA, "/robots.txt", false, 0)
	if !strings.Contains(string(robots.Response.Body), "Disallow: /kb/") {
		t.Fatalf("robots: %s", robots.Response.Body)
	}
	if !strings.Contains(string(m.Serve(sessA, "/sitemap.xml", false, 0).Response.Body), m.EntryPath(sessA)) {
		t.Fatal("sitemap lacks the entry")
	}
	page := m.Serve(sessA, m.EntryPath(sessA), true, 0)
	body := string(page.Response.Body)
	for _, r := range []MazePage{robots, page} {
		if r.Response.Headers["x-robots-tag"] != "noindex, nofollow, noarchive" {
			t.Fatalf("headers %v", r.Response.Headers)
		}
	}
	if !strings.Contains(body, `<meta name="robots" content="noindex,nofollow,noarchive">`) {
		t.Fatal("no meta robots")
	}
	if strings.Count(body, "<a ") != strings.Count(body, `rel="nofollow"`) {
		t.Fatal("a link without nofollow")
	}
	for _, h := range hrefs(body) {
		if !strings.HasPrefix(h, "/kb/") {
			t.Fatalf("link leaves the maze: %s", h)
		}
	}
	nf := m.notFound(sessA, true)
	if nf.Status != 404 || !strings.Contains(string(nf.Body), `<nav hidden aria-hidden="true" style="display:none"><a href="`+m.EntryPath(sessA)+`" rel="nofollow" tabindex="-1">`) {
		t.Fatalf("404: %s", nf.Body)
	}
}

// TestMazeContentIsPassiveAndSchemaWordsFiltered (BK-Z35, BK-V20, BK-V32): todo texto passa no IsSafe e palavra
// perigosa vinda de nome de campo nunca vira tema.
func TestMazeContentIsPassiveAndSchemaWordsFiltered(t *testing.T) {
	sc, err := schema.LoadOpenAPI([]byte(`{"openapi":"3.0.3","paths":{"/v1/scripts/{id}":{"get":{"responses":{"200":{"content":{"application/json":{"schema":
{"type":"object","properties":{"execPayload":{"type":"string"},"downloadUrl":{"type":"string"},"loanContract":{"type":"string"}}}}}}}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	m := NewMaze(key, DefaultMazeConfig(), sc, &fixedClock{t0})
	for _, w := range m.topics {
		if !IsSafe(w) || w == "script" || w == "payload" || w == "download" || w == "exec" {
			t.Fatalf("unsafe topic %q", w)
		}
	}
	has := func(w string) bool {
		for _, x := range m.topics {
			if x == w {
				return true
			}
		}
		return false
	}
	if !has("loan") || !has("contract") {
		t.Fatalf("schema words missing: %v", m.topics)
	}
	n := m.root(sessA)
	for i := range 300 {
		d := m.doc(n, 3000)
		if !IsSafe(mazeText(d)) {
			t.Fatalf("unsafe page text: %s", mazeText(d))
		}
		n = m.child(n, "child", i%5)
	}
}

// TestMazeBudgets (BK-Z36, BK-Z43, ST-323): teto por sessão vira 404; teto do dia some com o labirinto e a porta; no dia
// seguinte ele volta.
func TestMazeBudgets(t *testing.T) {
	ck := &fixedClock{t0}
	cfg := DefaultMazeConfig()
	cfg.MaxBytesPerDay = 20_000
	m := NewMaze(key, cfg, testSchema(t), ck)
	z := newTestZone(t, ck, m, nil)
	served := 0
	for i := 0; i < 50 && m.Available(); i++ {
		h := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: m.EntryPath(sessA)})
		if h.Response.Status == 200 {
			served++
		}
	}
	if m.Available() || served == 0 {
		t.Fatalf("daily cap never tripped (%d pages)", served)
	}
	h := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: "/v1/customers"})
	if _, ok := h.Response.Headers["link"]; ok {
		t.Fatal("entry still announced with the maze off")
	}
	if h := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: m.EntryPath(sessA)}); h.Response.Status != 404 {
		t.Fatalf("maze off but served %d", h.Response.Status)
	}
	ck.now = ck.now.Add(24 * time.Hour)
	if !m.Available() {
		t.Fatal("maze did not come back the next day")
	}

	cfg = DefaultMazeConfig()
	cfg.MaxPagesPerSession = 3
	m2 := NewMaze(key, cfg, testSchema(t), ck)
	z2 := newTestZone(t, ck, m2, nil)
	codes := []int{}
	for range 5 {
		codes = append(codes, z2.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: "/kb/"}).Response.Status)
	}
	if fmtInts(codes) != "200 200 200 404 404" {
		t.Fatalf("per-session cap: %v", codes)
	}
}

func fmtInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = itoa(int64(n))
	}
	return strings.Join(s, " ")
}

func fastTactics() TacticConfig {
	c := DefaultTacticConfig()
	c.DumpRows = 400
	c.DumpMaxBytes = 64 << 10
	return c
}

func newTestZone(t *testing.T, ck Clock, m *Maze, tc *TacticConfig) *Zone {
	t.Helper()
	th := DefaultStageThresholds()
	z := NewZone(testSchema(t), key, th, DefaultReservedRanges(), nil, NewCostBreaker(1, 1, 1, ck), NewMetrics(), SinkFunc(func(Indicator) {}), ck, "/v1")
	if m != nil {
		z.EnableMaze(m)
	}
	if tc != nil {
		z.EnableTactics(NewTactics(*tc, DefaultReservedRanges(), mint))
	}
	return z
}

// TestBlindTimeOracleIsConsistentAndSlow (BK-Z81, ST-683): o atraso pedido vale sempre do mesmo jeito, por cima de uma
// base alta; com condição no payload, a resposta (atrasa ou não) é fixa por payload e varia entre payloads.
func TestBlindTimeOracleIsConsistentAndSlow(t *testing.T) {
	ck := &fixedClock{t0}
	tc := fastTactics()
	z := newTestZone(t, ck, nil, &tc)
	ask := func(q string) time.Duration {
		return z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: "/v1/customers?q=" + q}).Plan.Latency
	}
	plain := ask("1%27%20AND%20SLEEP(5)--%20")
	if plain < tc.BlindBase+5*time.Second || plain > tc.BlindBase+5*time.Second+400*time.Millisecond {
		t.Fatalf("unconditional sleep: %v", plain)
	}
	if l := ask("1%27%20AND%20SLEEP(500)--%20"); l > tc.BlindBase+tc.BlindMaxDelay+400*time.Millisecond {
		t.Fatalf("delay not capped: %v", l)
	}
	if l := ask("1;WAITFOR%20DELAY%20%270:0:4%27--"); l < tc.BlindBase+4*time.Second {
		t.Fatalf("waitfor: %v", l)
	}
	trues, falses := 0, 0
	for i := range 40 {
		q := "1%27%20AND%20IF(ASCII(SUBSTRING(database(),1,1))%3E" + itoa(int64(60+i)) + ",SLEEP(3),0)--%20"
		first, second := ask(q), ask(q)
		if (first >= tc.BlindBase+3*time.Second) != (second >= tc.BlindBase+3*time.Second) {
			t.Fatalf("oracle changed its answer for %s", q)
		}
		if first < tc.BlindBase {
			t.Fatalf("below the base: %v", first)
		}
		if first >= tc.BlindBase+3*time.Second {
			trues++
		} else {
			falses++
		}
	}
	if trues == 0 || falses == 0 {
		t.Fatalf("oracle always answers the same: %d true, %d false", trues, falses)
	}
}

// TestInjectionHitDumpsLotsOfFakeData (BK-Z82, BK-Z25, BK-V23, ST-684): demora, vem muito dado, sempre o mesmo para o mesmo
// payload, com canary em cada linha e nada fora das faixas reservadas.
func TestInjectionHitDumpsLotsOfFakeData(t *testing.T) {
	ck := &fixedClock{t0}
	tc := fastTactics()
	z := newTestZone(t, ck, nil, &tc)
	q := "/v1/customers?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20"
	a := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: q})
	b := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: q})
	if a.Plan.Latency < tc.DumpLatency || a.Plan.DripBytesPerSecond != tc.DripBytesPerSec {
		t.Fatalf("dump plan %+v", a.Plan)
	}
	if len(a.Response.Body) < 32<<10 || len(a.Response.Body) > tc.DumpMaxBytes || string(a.Response.Body) != string(b.Response.Body) {
		t.Fatalf("dump size %d or not stable", len(a.Response.Body))
	}
	var out struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(a.Response.Body, &out); err != nil || len(out.Rows) < 100 {
		t.Fatalf("%v %d", err, len(out.Rows))
	}
	for _, r := range out.Rows {
		if !mint.IsCanary(r["api_key"].(string)) || !strings.HasPrefix(r["account"].(string), "999") ||
			!strings.HasSuffix(r["email"].(string), ".com") && !strings.HasSuffix(r["email"].(string), ".net") && !strings.HasSuffix(r["email"].(string), ".org") {
			t.Fatalf("row %v", r)
		}
		if !strings.Contains(r["email"].(string), "@example.") {
			t.Fatalf("email outside the reserved domains: %v", r["email"])
		}
	}
}

// TestTacticsAlternate (BK-Z80, ST-681): dentro de uma janela a tática é fixa; ao longo das janelas ela muda; varredura
// puxa para o labirinto.
func TestTacticsAlternate(t *testing.T) {
	tc := DefaultTacticConfig()
	ts := NewTactics(tc, DefaultReservedRanges(), mint)
	count := map[Tactic]int{}
	reconMaze, otherMaze := 0, 0
	for i := range 400 {
		s := NewSessionState("sess-"+itoa(int64(1000+i))+"-AAAAAAAAAAAAAAAA", "s", t0)
		now := t0.Add(time.Duration(i%7) * tc.Window)
		a := ts.choose(s, probe{kind: KindOther}, Hold, now)
		if a != ts.choose(s, probe{kind: KindOther}, Hold, now.Add(tc.Window/3)) {
			t.Fatal("tactic changed inside a window")
		}
		count[a]++
		if a == TacticMaze {
			otherMaze++
		}
		if ts.choose(s, probe{kind: KindRecon}, Hold, now) == TacticMaze {
			reconMaze++
		}
	}
	if count[TacticMaze] == 0 || count[TacticTarpit] == 0 || count[TacticHybrid] == 0 {
		t.Fatalf("not all tactics used: %v", count)
	}
	if reconMaze <= otherMaze {
		t.Fatalf("recon should lean to the maze: %d vs %d", reconMaze, otherMaze)
	}
	s := NewSessionState(sessA, "s", t0)
	if ts.choose(s, probe{kind: KindBlindTime}, Hook, t0) != TacticBlind || ts.choose(s, probe{kind: KindInjection}, Hook, t0) != TacticDump {
		t.Fatal("blind and injection must keep their tactic")
	}
	tp := ts.loadPlan(s, ResponsePlan{Stage: Hold, Latency: 80 * time.Millisecond}, 5)
	if tp.Latency < time.Duration(0.7*float64(tc.LoadLatency)) || tp.DripBytesPerSecond != tc.DripBytesPerSec {
		t.Fatalf("load plan %+v", tp)
	}
}

func TestInspectKinds(t *testing.T) {
	cases := map[string]AttackKind{
		"/v1/customers?q=1' AND SLEEP(5)-- ":                  KindBlindTime,
		"/v1/customers?q=1);SELECT pg_sleep(4)--":             KindBlindTime,
		"/v1/customers?q=1 AND BENCHMARK(5000000,MD5(1))":     KindBlindTime,
		"/v1/customers?id=1' OR '1'='1":                       KindInjection,
		"/v1/customers?id=1 UNION ALL SELECT null,null--":     KindInjection,
		"/v1/customers?id=1 order by 7":                       KindInjection,
		"/v1/customers/6f1c2b9e-7b4a-4f3e-9a1d-2c3b4d5e6f70":  KindOther,
		"/v1/statements?nextCursor=abc&description=or+orange": KindOther,
	}
	for in, want := range cases {
		if got := inspect(in, nil, "jti-replay", nil).kind; got != want {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
	if inspect("/v1/login", []byte("user=admin'--&pass=x"), "", nil).kind != KindInjection {
		t.Error("body injection missed")
	}
	if inspect("/whatever", nil, "unknown-route", nil).kind != KindRecon {
		t.Error("recon missed")
	}
}

// TestCostLedgerAndTelemetry (BK-Z40, BK-Z41, ST-687): a conta segue a fórmula publicada, o multiplicador usa a linha de
// base do gate, e o evento cabe no catálogo da telemetria.
func TestCostLedgerAndTelemetry(t *testing.T) {
	ck := &fixedClock{t0}
	m := testMaze(t, ck)
	z := newTestZone(t, ck, m, nil)
	var got []CostReport
	z.SetCostSink(CostSinkFunc(func(r CostReport) { got = append(got, r) }), DefaultCostModel())
	var bytes []int
	paths := []string{m.EntryPath(sessA), "/v1/customers", "/robots.txt"}
	for i, p := range paths {
		h := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: p, Prior: "requests=4;bytes=8000"})
		bytes = append(bytes, len(h.Response.Body))
		ck.now = ck.now.Add(time.Duration(i+1) * time.Second)
	}
	hidden := m.doc(m.root(sessA), m.cfg.PageChars).Hidden.Href
	h := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: hidden, Accept: "text/html"})
	bytes = append(bytes, len(h.Response.Body))
	ck.now = ck.now.Add(time.Hour)
	z.sweepIfDue(ck.now)
	if len(got) != 1 {
		t.Fatalf("%d reports", len(got))
	}
	r := got[0]
	var lin, ctx, sum int64
	for _, b := range bytes {
		sum += int64(b) / 4
		lin += 300 + int64(b)/4
		ctx += 300 + min(100_000, sum)
	}
	if r.Requests != 4 || r.EstTokens != lin || r.EstTokensCtx != ctx || r.MazePages != 2 || r.MazeNodes != 2 || r.HiddenFollowed != 1 {
		t.Fatalf("report %+v (want linear %d, context %d)", r, lin, ctx)
	}
	if want := float64(lin) / float64(4*300+8000/4); r.Multiplier < want-1e-9 || r.Multiplier > want+1e-9 {
		t.Fatalf("multiplier %v want %v", r.Multiplier, want)
	}
	raw := r.TelemetryRaw(t0)
	spec, ok := telemetry.Catalog[raw.Type]
	if !ok || spec.Source != raw.Source {
		t.Fatal("event type not in the catalog")
	}
	for k := range raw.Attrs {
		if _, ok := spec.Attrs[k]; !ok {
			t.Fatalf("attribute %s not declared", k)
		}
	}
	if !strings.Contains(z.metrics.Prometheus(), `possessio_deceive_attack_cost_tokens_estimate_total{route="/v1",source_class="automated",model="linear"} `+itoa(lin)) {
		t.Fatalf("prometheus:\n%s", z.metrics.Prometheus())
	}
}

// TestEntryLinkHeaderAndHTMLNotFound: com o labirinto ligado, a resposta da API leva a porta no cabeçalho Link e o
// 404 em HTML a leva escondida.
func TestEntryLinkHeaderAndHTMLNotFound(t *testing.T) {
	ck := &fixedClock{t0}
	m := testMaze(t, ck)
	z := newTestZone(t, ck, m, nil)
	h := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: "/v1/customers"})
	if h.Response.Headers["link"] != "<"+m.EntryPath(sessA)+`>; rel="help"` {
		t.Fatalf("link header %q", h.Response.Headers["link"])
	}
	nf := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: "/admin", Accept: "text/html,*/*"})
	if nf.Response.Status != 404 || !strings.Contains(string(nf.Response.Body), "<nav hidden") {
		t.Fatalf("html 404: %d %s", nf.Response.Status, nf.Response.Body)
	}
	plain := newTestZone(t, ck, nil, nil).Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: "/v1/customers"})
	if _, ok := plain.Response.Headers["link"]; ok {
		t.Fatal("link header with the maze off")
	}
}

// TestZoneAdmissionStaleAndFull (BK-Z72..Z75, ST-685): quem só repete o que a zona já viu sai e é avisado ao gate; zona
// lotada recusa a sessão nova; o passeio no labirinto não conta como repetição.
func TestZoneAdmissionStaleAndFull(t *testing.T) {
	ck := &fixedClock{t0}
	m := testMaze(t, ck)
	z := newTestZone(t, ck, m, nil)
	var expelled []string
	a := DefaultZoneAdmission()
	a.MaxLive = 2
	z.SetAdmission(a, func(s string, r deceive.ExpelReason) { expelled = append(expelled, s+":"+string(r)) })
	closed := false
	for i := range 200 {
		ck.now = ck.now.Add(5 * time.Second)
		h := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: "/v1/customers?page=" + itoa(int64(i))})
		if h.Plan.Close {
			closed = true
			break
		}
	}
	if !closed || len(expelled) != 1 || expelled[0] != sessA+":stale" {
		t.Fatalf("stale session not expelled: %v", expelled)
	}
	expelled = nil
	ck.now = t0
	z2 := newTestZone(t, ck, m, nil)
	z2.SetAdmission(a, func(s string, r deceive.ExpelReason) { expelled = append(expelled, s+":"+string(r)) })
	path := m.EntryPath(sessA)
	for i := range 200 {
		ck.now = ck.now.Add(5 * time.Second)
		if h := z2.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: path}); h.Plan.Close {
			t.Fatalf("maze walker expelled at %d", i)
		}
	}
	z2.Handle(ZoneRequest{SessionID: "sess-BBBBBBBBBBBBBBBBBBBBBB", Source: "s", Method: "GET", PathAndQuery: "/v1/customers"})
	if h := z2.Handle(ZoneRequest{SessionID: "sess-CCCCCCCCCCCCCCCCCCCCCC", Source: "s", Method: "GET", PathAndQuery: "/v1/customers"}); !h.Plan.Close ||
		len(expelled) != 1 || expelled[0] != "sess-CCCCCCCCCCCCCCCCCCCCCC:full" {
		t.Fatalf("full zone: %v %v", h.Plan, expelled)
	}
}
