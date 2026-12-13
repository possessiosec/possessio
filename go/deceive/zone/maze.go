// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"crypto/hmac"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"html"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"possessiosec.com/possessio/go/deceive/schema"
)

// O labirinto (S-0036, BK-Z33, BK-Z37..Z39): uma base de conhecimento falsa e sem fim, servida só dentro da zona
// de engano. Cada página é calculada da chave de deception e do token no caminho, sem nada guardado: a mesma página
// volta igual na segunda visita, e cada página aponta para outras que ninguém visitou ainda. O texto vem do gerador
// barato (modelos de frase e vocabulário do esquema aprendido), nunca de um modelo de linguagem, então o nosso custo
// por página é de microssegundos e fica limitado pelos tetos do MazeConfig.

// MazeConfig são os parâmetros do labirinto; tudo é configuração (BK-V30).
type MazeConfig struct {
	Prefix             string        // raiz do labirinto na zona, por exemplo "/kb"
	MinLinks, MaxLinks int           // links "relacionados" por página
	SeeAlso            int           // links "veja também" por página (mesmo nível)
	PageChars          int           // texto corrido por página fora do Burn (no Burn vale o TextChars do plano)
	MaxPagesPerSession int           // páginas por sessão; depois, 404 comum (nosso custo, BK-Z36)
	MaxBytesPerDay     int64         // bytes de labirinto por dia, todas as sessões; depois o labirinto some
	MaxWallPerDay      time.Duration // tempo nosso de geração por dia; depois o labirinto some (BK-Z43)
	EntryLinkHeader    bool          // anunciar o labirinto no cabeçalho Link das respostas da zona
}

// DefaultMazeConfig são os valores da attack-cost.md §4.
func DefaultMazeConfig() MazeConfig {
	return MazeConfig{Prefix: "/kb", MinLinks: 5, MaxLinks: 9, SeeAlso: 3, PageChars: 3000, MaxPagesPerSession: 5000,
		MaxBytesPerDay: 2 << 30, MaxWallPerDay: 10 * time.Minute, EntryLinkHeader: true}
}

var rePrefix = regexp.MustCompile(`^/[a-z][a-z0-9-]{0,30}$`)

// Validate confere a configuração.
func (c MazeConfig) Validate() error {
	switch {
	case !rePrefix.MatchString(c.Prefix):
		return errors.New("maze prefix must look like /kb")
	case c.MinLinks < 1 || c.MaxLinks < c.MinLinks || c.MaxLinks > 32:
		return errors.New("need 1 <= MinLinks <= MaxLinks <= 32")
	case c.SeeAlso < 0 || c.SeeAlso > 8:
		return errors.New("SeeAlso must be in [0, 8]")
	case c.PageChars < 200 || c.PageChars > 200_000:
		return errors.New("PageChars must be in [200, 200000]")
	case c.MaxPagesPerSession < 1 || c.MaxBytesPerDay < 1 || c.MaxWallPerDay <= 0:
		return errors.New("maze budgets must be positive")
	}
	return nil
}

// Layout do token (21 bytes, 34 caracteres em base32 minúsculo): flags | nível (2) | tema (2) | tema do pai (2) |
// id (8) | etiqueta (6). A etiqueta é HMAC da chave de deception sobre os 15 primeiros bytes: só a zona cria token
// válido, e o gate reconhece um token sem estado (MazeTokenIn), como reconhece um canary.
const (
	tokenBytes  = 21
	tokenChars  = 34
	flagHidden  = 1 // link escondido de humanos; quem o segue lê o HTML cru
	maxMazeSeen = 4096
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

var reMazeToken = regexp.MustCompile(`[a-z2-7]{34}`)

type mazeNode struct {
	flags                byte
	depth, topic, ptopic uint16
	id                   uint64
}

func (n mazeNode) raw(key []byte) []byte {
	b := make([]byte, tokenBytes)
	b[0] = n.flags
	binary.BigEndian.PutUint16(b[1:], n.depth)
	binary.BigEndian.PutUint16(b[3:], n.topic)
	binary.BigEndian.PutUint16(b[5:], n.ptopic)
	binary.BigEndian.PutUint64(b[7:], n.id)
	copy(b[15:], mac(key, []byte("maze\x00"), b[:15])[:6])
	return b
}

func (n mazeNode) token(key []byte) string { return strings.ToLower(b32.EncodeToString(n.raw(key))) }

func parseToken(key []byte, tok string) (mazeNode, bool) {
	if len(tok) != tokenChars {
		return mazeNode{}, false
	}
	b, err := b32.DecodeString(strings.ToUpper(tok))
	if err != nil || len(b) != tokenBytes {
		return mazeNode{}, false
	}
	if !hmac.Equal(b[15:], mac(key, []byte("maze\x00"), b[:15])[:6]) {
		return mazeNode{}, false
	}
	return mazeNode{flags: b[0], depth: binary.BigEndian.Uint16(b[1:]), topic: binary.BigEndian.Uint16(b[3:]),
		ptopic: binary.BigEndian.Uint16(b[5:]), id: binary.BigEndian.Uint64(b[7:])}, true
}

// MazeTokenIn diz se o texto (um caminho, uma query, um cabeçalho) carrega um token do labirinto desta chave. Serve
// ao gate: o labirinto só existe dentro da zona, então um token dele fora da zona é sinal de alta confiança, como o
// canary (BK-Z39). Sem estado e sem consulta à zona.
func MazeTokenIn(key []byte, text string) bool {
	for _, m := range reMazeToken.FindAllString(strings.ToLower(text), 8) {
		if _, ok := parseToken(key, m); ok {
			return true
		}
	}
	return false
}

// Maze é o labirinto montado. Seguro para uso concorrente.
type Maze struct {
	key    []byte
	cfg    MazeConfig
	topics []string
	f      *Flavor
	lx     *lexicon
	clock  Clock

	mu       sync.Mutex
	day      time.Time
	bytes    int64
	wall     time.Duration
	disabled bool
}

// NewMaze monta o labirinto com o vocabulário do esquema aprendido. Configuração inválida entra em pânico.
func NewMaze(key []byte, cfg MazeConfig, sc *schema.LearnedSchema, clock Clock) *Maze {
	if len(key) < 16 {
		panic("zone: deception key must have at least 16 bytes")
	}
	if err := cfg.Validate(); err != nil {
		panic("zone: " + err.Error())
	}
	return NewMazeFlavored(key, cfg, NewFlavor(key, HarvestInput{Schema: sc}), clock)
}

// NewMazeFlavored monta o labirinto com o sabor da instalação (BK-Z84..Z88).
func NewMazeFlavored(key []byte, cfg MazeConfig, f *Flavor, clock Clock) *Maze {
	if len(key) < 16 {
		panic("zone: deception key must have at least 16 bytes")
	}
	if err := cfg.Validate(); err != nil {
		panic("zone: " + err.Error())
	}
	return &Maze{key: append([]byte(nil), key...), cfg: cfg, topics: f.Topics, f: f, lx: f.lx, clock: clock}
}

// Flavor devolve o sabor da instalação.
func (m *Maze) Flavor() *Flavor { return m.f }

// Config devolve a configuração.
func (m *Maze) Config() MazeConfig { return m.cfg }

// Owns diz se o caminho é do labirinto (raiz, página, robots.txt ou sitemap.xml).
func (m *Maze) Owns(path string) bool {
	return path == m.cfg.Prefix || strings.HasPrefix(path, m.cfg.Prefix+"/") || path == "/robots.txt" || path == "/sitemap.xml"
}

// Available diz se o orçamento do dia ainda deixa o labirinto existir.
func (m *Maze) Available() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rollDay()
	return !m.disabled
}

func (m *Maze) rollDay() {
	d := m.clock.Now().UTC().Truncate(24 * time.Hour)
	if !d.Equal(m.day) {
		m.day, m.bytes, m.wall, m.disabled = d, 0, 0, false
	}
}

// charge soma o custo de uma página ao dia; passou de um teto, o labirinto some até o dia seguinte.
func (m *Maze) charge(n int64, wall time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rollDay()
	m.bytes += n
	m.wall += wall
	if m.bytes > m.cfg.MaxBytesPerDay || m.wall > m.cfg.MaxWallPerDay {
		m.disabled = true
	}
}

// topicIndex reduz v a um índice de tema, [0, len(m.topics)), já como uint16.
func (m *Maze) topicIndex(v int) uint16 {
	r := v % len(m.topics)
	if r < 0 {
		r += len(m.topics)
	}
	if r < 0 || r > math.MaxUint16 {
		return 0
	}
	return uint16(r)
}

// childByte é o byte baixo do índice do filho, o mesmo que byte(i), com a faixa conferida.
func childByte(i int) byte {
	v := i % 256
	if v < 0 {
		v += 256
	}
	if v < 0 || v > math.MaxUint8 {
		return 0
	}
	return byte(v)
}

func (m *Maze) root(session string) mazeNode {
	h := mac(m.key, []byte("maze-root\x00"+session))
	t := m.topicIndex(int(binary.BigEndian.Uint16(h[8:])))
	return mazeNode{topic: t, ptopic: t, id: binary.BigEndian.Uint64(h[:8])}
}

// EntryPath é a porta de entrada da sessão: a página raiz dela.
func (m *Maze) EntryPath(session string) string { return m.path(m.root(session)) }

func (m *Maze) path(n mazeNode) string {
	return m.cfg.Prefix + "/" + slug(m.title(n)) + "-" + n.token(m.key)
}

// child deriva o i-ésimo filho: o tema fica o mesmo na maior parte das vezes e, quando muda, vai para um vizinho,
// então a leitura em profundidade continua no mesmo assunto (coerência).
func (m *Maze) child(n mazeNode, kind string, i int) mazeNode {
	h := mac(m.key, []byte("maze-"+kind+"\x00"), binary.BigEndian.AppendUint64(nil, n.id), []byte{childByte(i)})
	r := seeded(string(h))
	t := n.topic
	if r.float64() >= 0.6 {
		t = m.topicIndex(int(n.topic) + 1 + r.intn(3))
	}
	depth := n.depth
	if kind == "child" && depth < 0xffff {
		depth++
	}
	return mazeNode{depth: depth, topic: t, ptopic: n.topic, id: binary.BigEndian.Uint64(h[:8])}
}

// MazePage é uma página pronta, com o que a métrica de custo precisa saber dela.
type MazePage struct {
	Response FakeResponse
	Node     uint64 // 0 para robots.txt, sitemap.xml e 404
	Depth    int
	Hidden   bool // a página veio de um link escondido de humanos
	Page     bool // é uma página do labirinto (não um 404)
}

// Serve responde um caminho do labirinto. html escolhe HTML ou JSON (cabeçalho Accept). textChars é o texto corrido
// da página (0 = o padrão).
func (m *Maze) Serve(session, path string, wantHTML bool, textChars int) MazePage {
	began := time.Now()
	var p MazePage
	switch {
	case path == "/robots.txt":
		// Buscadores legítimos respeitam o Disallow e nunca entram (BK-Z37); quem ignora o robots.txt acha aqui
		// a porta de entrada.
		p.Response = textResponse("text/plain; charset=utf-8", "User-agent: *\nDisallow: "+m.cfg.Prefix+"/\n")
	case path == "/sitemap.xml":
		var b strings.Builder
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<urlset>` + "\n")
		root := m.root(session)
		b.WriteString("  <url><loc>" + html.EscapeString(m.path(root)) + "</loc></url>\n")
		for i := range m.cfg.MinLinks {
			b.WriteString("  <url><loc>" + html.EscapeString(m.path(m.child(root, "child", i))) + "</loc></url>\n")
		}
		b.WriteString("</urlset>\n")
		p.Response = textResponse("application/xml", b.String())
	default:
		n, ok := m.lookup(session, path)
		if !ok {
			p.Response = m.notFound(session, wantHTML)
			break
		}
		if textChars <= 0 {
			textChars = m.cfg.PageChars
		}
		p = MazePage{Node: n.id, Depth: int(n.depth), Hidden: n.flags&flagHidden != 0, Page: true}
		p.Response = m.render(n, wantHTML, textChars)
	}
	noIndex(p.Response.Headers)
	m.charge(int64(len(p.Response.Body)), time.Since(began))
	return p
}

func (m *Maze) lookup(session, path string) (mazeNode, bool) {
	rest := strings.TrimPrefix(path, m.cfg.Prefix)
	if rest == "" || rest == "/" {
		return m.root(session), true
	}
	rest = strings.TrimPrefix(rest, "/")
	if strings.Contains(rest, "/") {
		return mazeNode{}, false
	}
	i := strings.LastIndexByte(rest, '-')
	return parseToken(m.key, rest[i+1:])
}

// notFound é o 404 da zona com a porta de entrada escondida: um link que nenhuma pessoa vê na tela e que só quem lê
// o HTML ou o cabeçalho segue (BK-Z38).
func (m *Maze) notFound(session string, wantHTML bool) FakeResponse {
	if !wantHTML {
		err := schema.NewObject()
		err.Set("error", "not_found")
		return jsonResponse(404, err, nil)
	}
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"" + m.lx.l["langTag"] + "\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex,nofollow\">")
	b.WriteString("<title>" + m.lx.l["nf"] + "</title></head><body><h1>" + m.lx.l["nf"] + "</h1><p>" + m.lx.l["nfText"] + "</p>")
	b.WriteString(hiddenNav(m.EntryPath(session), m.lx.l["kb"]))
	b.WriteString("</body></html>\n")
	r := textResponse("text/html; charset=utf-8", b.String())
	r.Status = 404
	return r
}

// hiddenNav é um bloco de links fora da tela e fora da árvore de acessibilidade: hidden, aria-hidden, tabindex -1
// e nofollow. Um navegador não o desenha; um leitor de tela não o lê; um buscador não o segue.
func hiddenNav(href, label string) string {
	return `<nav hidden aria-hidden="true" style="display:none"><a href="` + html.EscapeString(href) +
		`" rel="nofollow" tabindex="-1">` + html.EscapeString(label) + `</a></nav>`
}

func noIndex(h map[string]string) {
	h["x-robots-tag"] = "noindex, nofollow, noarchive"
	h["cache-control"] = "no-store"
}

func textResponse(ct, body string) FakeResponse {
	return FakeResponse{Status: 200, Headers: map[string]string{"content-type": ct}, Body: []byte(body)}
}

// ---------------------------------------------------------------- conteúdo

var (
	docTypes  = []string{"guide", "procedure", "policy", "overview", "reference", "runbook", "notes", "checklist", "review", "handbook"}
	teams     = []string{"operations", "back office", "compliance", "service desk", "reconciliation", "risk", "platform", "support"}
	statuses  = []string{"Active", "Pending review", "Superseded", "Draft", "Approved", "Archived"}
	mazeAdj   = []string{"monthly", "quarterly", "pending", "archived", "reviewed", "regular", "scheduled", "previous", "updated", "standard", "internal", "regional"}
	mazeVerb  = []string{"recorded", "reviewed", "settled", "posted", "updated", "confirmed", "reconciled", "registered", "closed", "noted", "approved", "filed"}
	mazeNouns = []string{"statement", "balance", "transfer", "branch", "account", "limit", "card", "contract", "invoice", "record",
		"summary", "notice", "schedule", "payment", "ledger", "batch", "report", "request", "customer", "settlement"}
	sentences = []string{
		"The %a %t %n is %v at the end of each %a cycle.",
		"Each %t %n keeps its %a %n until it is %v by the %m team.",
		"When a %t %n is %v, the related %n is %v on the %o business day.",
		"The %m team %v the %a %t %n and the matching %n.",
		"No change is %v to a %t %n during the %a window.",
		"A %a %n that differs from the %t %n is %v for a second review.",
		"Older %t %ns stay %v with the %a %n of the same period.",
		"The %t %n follows the %a %n rules described in %L.",
		"Exceptions to the %t %n are %v in %L before the %a cut-off.",
		"For the %o step, compare the %t %n with the %a %n.",
		"This section of the %t %d was %v after the %a %n review.",
		"Questions about the %t %n go to the %m team, as %v in %L.",
	}
	stopWords = map[string]bool{"id": true, "ids": true, "api": true, "v1": true, "v2": true, "v3": true, "uuid": true, "url": true,
		"uri": true, "href": true, "the": true, "and": true, "for": true, "get": true, "set": true, "list": true, "item": true,
		"items": true, "page": true, "next": true, "cursor": true, "total": true, "count": true, "data": true, "type": true, "token": true}
)

func collectNames(sh *schema.Shape, add func(string), depth int) {
	if sh == nil || depth > 6 {
		return
	}
	for _, name := range sh.Names {
		for _, w := range splitWords(name) {
			add(w)
		}
		collectNames(sh.Props[name], add, depth+1)
	}
	collectNames(sh.Items, add, depth+1)
}

// splitWords separa camelCase, snake_case e kebab-case.
func splitWords(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, c := range s {
		switch {
		case c == '_' || c == '-' || c == '.' || unicode.IsDigit(c):
			flush()
		case unicode.IsUpper(c):
			flush()
			cur.WriteRune(unicode.ToLower(c))
		default:
			cur.WriteRune(c)
		}
	}
	flush()
	return out
}

func (m *Maze) title(n mazeNode) string {
	r := seeded("maze-title", strconv.FormatUint(n.id, 16))
	t := m.topics[int(n.topic)%len(m.topics)]
	lx := m.lx
	d := lx.docTypes[r.intn(len(lx.docTypes))]
	a := lx.adj[r.intn(len(lx.adj))]
	no := lx.nouns[r.intn(len(lx.nouns))]
	return capitalize(lx.title(a, t, no, d, r.intn(3)))
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

var reSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slug(title string) string {
	s := strings.Trim(reSlug.ReplaceAllString(fold(strings.ToLower(title)), "-"), "-")
	if len(s) > 60 {
		s = strings.TrimRight(s[:60], "-")
	}
	return s
}

type mazeLink struct {
	Title, Href, Summary string
}

type mazeSection struct {
	Heading    string
	Paragraphs []string
	Inline     []mazeLink // links citados no texto, na ordem em que aparecem
}

type mazeDoc struct {
	Title, Reference, Owner, Status, Reviewed, Series string
	Sections                                          []mazeSection
	Records                                           [][4]string
	Related, SeeAlso                                  []mazeLink
	Hidden                                            mazeLink
}

func (m *Maze) link(n mazeNode) mazeLink {
	r := seeded("maze-summary", strconv.FormatUint(n.id, 16))
	t := m.topics[int(n.topic)%len(m.topics)]
	lx := m.lx
	sum := capitalize(lx.summary(lx.adj[r.intn(len(lx.adj))], t, lx.nouns[r.intn(len(lx.nouns))], lx.verb[r.intn(len(lx.verb))]))
	return mazeLink{Title: m.title(n), Href: m.path(n), Summary: sum}
}

// doc calcula a página inteira a partir do nó. Nada de estado: mesma entrada, mesma página.
func (m *Maze) doc(n mazeNode, chars int) mazeDoc {
	r := seeded("maze-doc", strconv.FormatUint(n.id, 16), strconv.Itoa(chars))
	topic := m.topics[int(n.topic)%len(m.topics)]
	d := mazeDoc{
		Title:     m.title(n),
		Reference: "KB-" + strconv.FormatUint(n.id%9_000_000+1_000_000, 10),
		Owner:     capitalize(m.lx.teams[r.intn(len(m.lx.teams))]),
		Status:    m.lx.statuses[r.intn(len(m.lx.statuses))],
		Reviewed:  time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, r.intn(900)).Format("2006-01-02"),
		Series:    capitalize(m.topics[int(n.ptopic)%len(m.topics)]),
	}
	links := m.cfg.MinLinks + r.intn(m.cfg.MaxLinks-m.cfg.MinLinks+1)
	for i := range links {
		d.Related = append(d.Related, m.link(m.child(n, "child", i)))
	}
	for i := range m.cfg.SeeAlso {
		d.SeeAlso = append(d.SeeAlso, m.link(m.child(n, "see", i)))
	}
	h := m.child(n, "hidden", 0)
	h.flags |= flagHidden
	d.Hidden = m.link(h)
	sections := 3 + r.intn(3)
	per := max(1, chars/sections)
	inline := 0
	for s := range sections {
		sec := mazeSection{Heading: capitalize(m.lx.summaryHeading(m.lx.adj[r.intn(len(m.lx.adj))], topic, m.lx.nouns[r.intn(len(m.lx.nouns))]))}
		if s == 0 {
			sec.Heading = m.lx.l["scope"]
		}
		size := 0
		for size < per {
			var p strings.Builder
			for k := 0; k < 3+r.intn(4); k++ {
				if p.Len() > 0 {
					p.WriteByte(' ')
				}
				var cited *mazeLink
				if inline < len(d.Related) {
					cited = &d.Related[inline]
				}
				if cited == nil || r.float64() < 0.5 {
					if s := m.f.chain.sentence(r); s != "" && r.float64() < 0.4 {
						p.WriteString(s)
						continue
					}
				}
				used := m.sentence(&p, r, topic, cited)
				if used {
					sec.Inline = append(sec.Inline, *cited)
					inline++
				}
			}
			sec.Paragraphs = append(sec.Paragraphs, p.String())
			size += p.Len()
		}
		d.Sections = append(d.Sections, sec)
	}
	rows := 4 + r.intn(5)
	for range rows {
		d.Records = append(d.Records, [4]string{
			"REF-999" + strconv.Itoa(1000000+r.intn(8999999)),
			capitalize(m.lx.nouns[r.intn(len(m.lx.nouns))]),
			m.lx.statuses[r.intn(len(m.lx.statuses))],
			time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, r.intn(900)).Format("2006-01-02")})
	}
	return d
}

// sentence escreve uma frase; devolve true quando citou o link (marcado com %L no modelo).
func (m *Maze) sentence(b *strings.Builder, r *rng, topic string, cited *mazeLink) bool {
	lx := m.lx
	t := lx.sentences[r.intn(len(lx.sentences))]
	used := false
	for i := 0; i < len(t); i++ {
		c := t[i]
		if c != '%' || i+1 >= len(t) {
			b.WriteByte(c)
			continue
		}
		i++
		switch t[i] {
		case 't':
			b.WriteString(topic)
		case 'a':
			b.WriteString(lx.adj[r.intn(len(lx.adj))])
		case 'n':
			b.WriteString(lx.nouns[r.intn(len(lx.nouns))])
		case 'v':
			b.WriteString(lx.verb[r.intn(len(lx.verb))])
		case 'o':
			b.WriteString(lx.ord[r.intn(len(lx.ord))])
		case 'm':
			b.WriteString(lx.teams[r.intn(len(lx.teams))])
		case 'd':
			b.WriteString(lx.docTypes[r.intn(len(lx.docTypes))])
		case 'L':
			if cited != nil && !used {
				b.WriteString(lx.cite + "\x01" + cited.Title + "\x02")
				used = true
			} else {
				b.WriteString(lx.ref(topic, lx.docTypes[r.intn(len(lx.docTypes))]))
			}
		}
	}
	return used
}

func (m *Maze) render(n mazeNode, wantHTML bool, chars int) FakeResponse {
	d := m.doc(n, chars)
	if wantHTML {
		return textResponse("text/html; charset=utf-8", renderHTML(d, m.cfg.Prefix, m.lx))
	}
	return jsonResponse(200, renderJSON(d), nil)
}

// plainInline tira as marcas de link do texto (para o JSON e para a checagem de conteúdo).
func plainInline(p string) string {
	return strings.NewReplacer("\x01", "", "\x02", "").Replace(p)
}

func renderJSON(d mazeDoc) *schema.Object {
	o := schema.NewObject()
	o.Set("title", d.Title)
	o.Set("reference", d.Reference)
	o.Set("owner", d.Owner)
	o.Set("status", d.Status)
	o.Set("reviewedAt", d.Reviewed)
	o.Set("series", d.Series)
	secs := []any{}
	for _, s := range d.Sections {
		so := schema.NewObject()
		so.Set("heading", s.Heading)
		ps := []any{}
		for _, p := range s.Paragraphs {
			ps = append(ps, plainInline(p))
		}
		so.Set("paragraphs", ps)
		secs = append(secs, so)
	}
	o.Set("sections", secs)
	recs := []any{}
	for _, r := range d.Records {
		ro := schema.NewObject()
		ro.Set("reference", r[0])
		ro.Set("kind", r[1])
		ro.Set("status", r[2])
		ro.Set("date", r[3])
		recs = append(recs, ro)
	}
	o.Set("records", recs)
	links := func(ls []mazeLink) []any {
		out := []any{}
		for _, l := range ls {
			lo := schema.NewObject()
			lo.Set("title", l.Title)
			lo.Set("href", l.Href)
			lo.Set("summary", l.Summary)
			out = append(out, lo)
		}
		return out
	}
	o.Set("related", links(d.Related))
	o.Set("seeAlso", links(d.SeeAlso))
	return o
}

func renderHTML(d mazeDoc, prefix string, lx *lexicon) string {
	e := html.EscapeString
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"" + lx.l["langTag"] + "\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex,nofollow,noarchive\">")
	b.WriteString("<title>" + e(d.Title) + "</title></head>\n<body>\n")
	b.WriteString(`<nav><a href="` + e(prefix+"/") + `" rel="nofollow">` + e(lx.l["kb"]) + `</a> / ` + e(d.Series) + "</nav>\n")
	b.WriteString("<article>\n<h1>" + e(d.Title) + "</h1>\n")
	b.WriteString("<p><small>" + e(d.Reference) + " · " + lx.l["owner"] + ": " + e(d.Owner) + " · " + lx.l["status"] + ": " + e(d.Status) + " · " + lx.l["reviewed"] + " " + e(d.Reviewed) + "</small></p>\n")
	for _, s := range d.Sections {
		b.WriteString("<h2>" + e(s.Heading) + "</h2>\n")
		li := 0
		for _, p := range s.Paragraphs {
			b.WriteString("<p>")
			for p != "" {
				i := strings.IndexByte(p, '\x01')
				if i < 0 {
					b.WriteString(e(p))
					break
				}
				j := strings.IndexByte(p, '\x02')
				b.WriteString(e(p[:i]))
				href := prefix + "/"
				if li < len(s.Inline) {
					href = s.Inline[li].Href
				}
				li++
				b.WriteString(`<a href="` + e(href) + `" rel="nofollow">` + e(p[i+1:j]) + "</a>")
				p = p[j+1:]
			}
			b.WriteString("</p>\n")
		}
	}
	b.WriteString("<table>\n<tr><th>" + lx.l["ref"] + "</th><th>" + lx.l["kind"] + "</th><th>" + lx.l["status"] + "</th><th>" + lx.l["date"] + "</th></tr>\n")
	for _, r := range d.Records {
		b.WriteString("<tr><td>" + e(r[0]) + "</td><td>" + e(r[1]) + "</td><td>" + e(r[2]) + "</td><td>" + e(r[3]) + "</td></tr>\n")
	}
	b.WriteString("</table>\n<h2>" + lx.l["related"] + "</h2>\n<ul>\n")
	for _, l := range d.Related {
		b.WriteString(`<li><a href="` + e(l.Href) + `" rel="nofollow">` + e(l.Title) + "</a>: " + e(l.Summary) + "</li>\n")
	}
	b.WriteString("</ul>\n<h2>" + lx.l["see"] + "</h2>\n<ul>\n")
	for _, l := range d.SeeAlso {
		b.WriteString(`<li><a href="` + e(l.Href) + `" rel="nofollow">` + e(l.Title) + "</a></li>\n")
	}
	b.WriteString("</ul>\n</article>\n")
	b.WriteString(hiddenNav(d.Hidden.Href, d.Hidden.Title) + "\n")
	b.WriteString("</body></html>\n")
	return b.String()
}

// mazeText junta todo o texto visível de uma página (sem marcação), para a checagem de conteúdo dos testes.
func mazeText(d mazeDoc) string {
	var b strings.Builder
	w := func(s string) { b.WriteString(s); b.WriteByte('\n') }
	w(d.Title)
	w(d.Reference + " " + d.Owner + " " + d.Status + " " + d.Reviewed + " " + d.Series)
	for _, s := range d.Sections {
		w(s.Heading)
		for _, p := range s.Paragraphs {
			w(plainInline(p))
		}
	}
	for _, r := range d.Records {
		w(strings.Join(r[:], " "))
	}
	for _, l := range append(append(append([]mazeLink(nil), d.Related...), d.SeeAlso...), d.Hidden) {
		w(l.Title + " " + l.Summary)
	}
	return b.String()
}
