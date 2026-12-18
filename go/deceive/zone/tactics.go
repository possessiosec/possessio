// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/deceive/schema"
)

// Táticas do atoleiro (BK-Z30, BK-Z33, BK-Z80..Z82): o labirinto gasta tokens, a lentidão gasta tempo e prende a
// atenção. A zona alterna entre elas por sessão, conforme o tipo de ataque e o momento: às vezes só uma, às vezes as
// duas juntas. Para injeção de SQL cega por tempo a zona responde como um banco de verdade, só que lento: o atraso
// pedido no comando é respeitado sempre do mesmo jeito, por cima de uma latência base alta. Quando a injeção
// "acerta", vem depois de muito tempo um volume grande de dados falsos e coerentes.

// Tactic é a tática escolhida para uma requisição.
type Tactic int

const (
	// TacticPlain: só a máquina de fases (sem as táticas ligadas, ou nada a acrescentar).
	TacticPlain Tactic = iota
	// TacticMaze: resposta rápida e rica, com a porta do labirinto; gasta tokens.
	TacticMaze
	// TacticTarpit: simula servidor sobrecarregado; latência alta com variação, corpo gotejado, 503 ocasional.
	TacticTarpit
	// TacticHybrid: o labirinto, mas devagar.
	TacticHybrid
	// TacticBlind: oráculo de tempo de SQL cego, consistente e lento.
	TacticBlind
	// TacticDump: a injeção "funcionou": demora e devolve um caminhão de dados falsos.
	TacticDump
	// TacticCatalog: enumeração do esquema; um catálogo falso enorme, lento e coerente (BK-Z83).
	TacticCatalog
	// TacticSecret: arquivo sensível falso (.git, .env, dump, backup), devagar e marcado (BK-TRAP13).
	TacticSecret
)

var tacticNames = [...]string{"plain", "maze", "tarpit", "hybrid", "blind", "dump", "catalog", "secret"}

func (t Tactic) String() string { return tacticNames[t] }

// AttackKind é o tipo de ataque visto na requisição desviada.
type AttackKind int

const (
	// KindOther: nada reconhecido (abuso de API, credencial, replay).
	KindOther AttackKind = iota
	// KindRecon: varredura de caminhos, robots.txt, sitemap, labirinto.
	KindRecon
	// KindInjection: injeção de SQL por união, booleana ou por erro.
	KindInjection
	// KindBlindTime: injeção de SQL cega por tempo (sleep, pg_sleep, waitfor delay, benchmark).
	KindBlindTime
	// KindSchemaEnum: enumeração do esquema do banco (information_schema, pg_catalog, SHOW TABLES).
	KindSchemaEnum
)

var kindNames = [...]string{"other", "recon", "injection", "blind_time", "schema_enum"}

func (k AttackKind) String() string { return kindNames[k] }

// TacticConfig são os parâmetros das táticas; tudo é configuração (BK-V30).
type TacticConfig struct {
	Window          time.Duration // de quanto em quanto tempo a sessão pode trocar de tática
	LoadLatency     time.Duration // latência base da "carga alta" (Tarpit e Hybrid), com variação
	LoadLatencyMax  time.Duration // teto da carga alta
	LoadErrorRate   float64       // fração de 503 "servidor ocupado" no Tarpit
	BlindBase       time.Duration // latência base do oráculo cego, alta "por padrão"
	BlindMaxDelay   time.Duration // atraso pedido no comando é cortado aqui
	DumpLatency     time.Duration // espera antes do despejo
	DumpRows        int           // linhas do despejo
	DumpMaxBytes    int           // teto do corpo do despejo
	DripBytesPerSec int           // gotejamento no Tarpit, no Hybrid e no despejo
	CatalogTables   int           // tabelas da base do catálogo falso; 0 = o tamanho do perfil da instalação (400 a 900)
	CatalogLatency  time.Duration // espera base de cada consulta ao catálogo
	CatalogPerRow   time.Duration // espera a mais por linha devolvida
	CatalogMaxWait  time.Duration // teto da espera do catálogo
}

// DefaultTacticConfig são os valores da attack-cost.md §4.
func DefaultTacticConfig() TacticConfig {
	return TacticConfig{Window: 90 * time.Second, LoadLatency: 4 * time.Second, LoadLatencyMax: 12 * time.Second, LoadErrorRate: 0.15,
		BlindBase: 6 * time.Second, BlindMaxDelay: 15 * time.Second, DumpLatency: 9 * time.Second, DumpRows: 2000, DumpMaxBytes: 512 << 10,
		DripBytesPerSec: 2048, CatalogTables: 0, CatalogLatency: 7 * time.Second, CatalogPerRow: 20 * time.Millisecond,
		CatalogMaxWait: 45 * time.Second}
}

// Validate confere a configuração.
func (c TacticConfig) Validate() error {
	switch {
	case c.Window <= 0:
		return errors.New("tactic window must be positive")
	case c.LoadLatency < 0 || c.LoadLatencyMax < c.LoadLatency:
		return errors.New("need 0 <= LoadLatency <= LoadLatencyMax")
	case !(c.LoadErrorRate >= 0 && c.LoadErrorRate <= 0.5):
		return errors.New("LoadErrorRate must be in [0, 0.5]")
	case c.BlindBase < 0 || c.BlindMaxDelay < 0 || c.BlindBase+c.BlindMaxDelay > 60*time.Second:
		return errors.New("blind base plus max delay must stay within 60s")
	case c.DumpRows < 1 || c.DumpRows > 100_000 || c.DumpMaxBytes < 1024 || c.DumpMaxBytes > 8<<20:
		return errors.New("dump rows in [1, 100000] and dump bytes in [1KiB, 8MiB]")
	case c.DripBytesPerSec < 0:
		return errors.New("DripBytesPerSec must not be negative")
	case c.CatalogTables < 0 || c.CatalogTables > 20_000 || c.CatalogLatency < 0 || c.CatalogPerRow < 0 || c.CatalogMaxWait < c.CatalogLatency || c.CatalogMaxWait > 60*time.Second:
		return errors.New("catalog: tables in [1, 20000], 0 <= latency <= max wait <= 60s")
	}
	return nil
}

var (
	reSleep     = regexp.MustCompile(`(?i)\b(?:pg_sleep|sleep|dbms_lock\.sleep|dbms_session\.sleep)\s*\(\s*([0-9]{1,4}(?:\.[0-9]{1,3})?)\s*\)`)
	reWaitfor   = regexp.MustCompile(`(?i)\bwaitfor\s+delay\s+'([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})'`)
	reBenchmark = regexp.MustCompile(`(?i)\bbenchmark\s*\(\s*[0-9]{4,}`)
	reCondition = regexp.MustCompile(`(?i)\b(?:if|iif|elt)\s*\(|\bcase\s+when\b|[<>=]`)
	reParam     = regexp.MustCompile(`(^|[?&\n])[A-Za-z0-9_.\[\]-]{1,64}=`)
	reInjection = regexp.MustCompile(`(?i)\bunion\s+(?:all\s+)?select\b|\binformation_schema\b|'\s*or\s+'?[0-9a-z]+'?\s*=\s*'?[0-9a-z]+|\bor\s+[0-9]+\s*=\s*[0-9]+|'\s*--|'\s*#|\border\s+by\s+[0-9]+|\bextractvalue\s*\(|\bupdatexml\s*\(|\bselect\s+.{1,80}\bfrom\b`)
	reSpaces    = regexp.MustCompile(`\s+`)
)

// probe é o que a zona extraiu de uma requisição: o tipo, o atraso pedido (cego) e a forma normalizada do payload.
type probe struct {
	kind        AttackKind
	delay       time.Duration
	conditional bool
	payload     string
}

// inspect olha caminho, query e corpo (já cortado pelo servidor) atrás de injeção de SQL. Só lê; nada é executado.
func inspect(pathQuery string, body []byte, signal string, maze *Maze) probe {
	text := pathQuery
	if u, err := url.QueryUnescape(strings.ReplaceAll(pathQuery, "+", " ")); err == nil {
		text = u
	}
	if len(body) > 0 {
		b := string(body[:min(len(body), 16<<10)])
		if u, err := url.QueryUnescape(strings.ReplaceAll(b, "+", " ")); err == nil {
			b = u
		}
		text += "\n" + b
	}
	norm := strings.ToLower(reSpaces.ReplaceAllString(text, " "))
	cond := reParam.ReplaceAllString(text, " ") // o "=" que separa parâmetro e valor não é condição
	if m := reSleep.FindStringSubmatch(text); m != nil {
		f, _ := strconv.ParseFloat(m[1], 64)
		return probe{kind: KindBlindTime, delay: time.Duration(f * float64(time.Second)), conditional: reCondition.MatchString(cond), payload: norm}
	}
	if m := reWaitfor.FindStringSubmatch(text); m != nil {
		h, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi(m[2])
		s, _ := strconv.Atoi(m[3])
		return probe{kind: KindBlindTime, delay: time.Duration(h*3600+mi*60+s) * time.Second, conditional: reCondition.MatchString(cond), payload: norm}
	}
	if reBenchmark.MatchString(text) {
		return probe{kind: KindBlindTime, delay: 5 * time.Second, conditional: reCondition.MatchString(cond), payload: norm}
	}
	if reCatalog.MatchString(text) {
		return probe{kind: KindSchemaEnum, payload: norm}
	}
	if reInjection.MatchString(text) {
		return probe{kind: KindInjection, payload: norm}
	}
	path, _, _ := strings.Cut(pathQuery, "?")
	if (maze != nil && maze.Owns(path)) || strings.Contains(strings.ToLower(signal), "unknown") || strings.Contains(strings.ToLower(signal), "scan") {
		return probe{kind: KindRecon}
	}
	return probe{kind: KindOther}
}

// Tactics escolhe e aplica a tática. Sem estado próprio: a escolha vem da semente da sessão e da janela de tempo,
// então a mesma sessão na mesma janela vê a mesma tática, e o atacante não acha um padrão fixo para reconhecer.
type Tactics struct {
	cfg  TacticConfig
	data *SyntheticData
	mint *CanaryMint

	vocabMu sync.Mutex
	flavor  *Flavor // sabor da instalação (BK-Z84)
}

// NewTactics monta as táticas; configuração inválida entra em pânico.
func NewTactics(cfg TacticConfig, ranges ReservedRanges, mint *CanaryMint) *Tactics {
	if err := cfg.Validate(); err != nil {
		panic("zone: " + err.Error())
	}
	return &Tactics{cfg: cfg, data: NewSyntheticData(ranges, mint), mint: mint}
}

// Config devolve a configuração.
func (t *Tactics) Config() TacticConfig { return t.cfg }

// choose sorteia a tática da janela. Os pesos mudam com o tipo de ataque e com a fase: reconhecimento puxa para o
// labirinto; agente de LLM detectado puxa para o labirinto (tokens); quem insiste (Slow) puxa para a lentidão.
func (t *Tactics) choose(s *SessionState, p probe, stage Stage, now time.Time) Tactic {
	switch p.kind {
	case KindBlindTime:
		return TacticBlind
	case KindInjection:
		return TacticDump
	case KindSchemaEnum:
		return TacticCatalog
	}
	w := now.Sub(s.Start()) / t.cfg.Window
	r := seeded(s.ID(), "tactic", strconv.FormatInt(int64(w), 10))
	maze, tarpit := 0.35, 0.30 // o resto é híbrido
	if p.kind == KindRecon {
		maze, tarpit = 0.50, 0.15
	}
	if s.LLMAgent() {
		maze, tarpit = maze+0.15, tarpit-0.10
	}
	if stage >= Slow {
		maze, tarpit = maze-0.10, tarpit+0.15
	}
	x := r.float64()
	switch {
	case x < maze:
		return TacticMaze
	case x < maze+tarpit:
		return TacticTarpit
	default:
		return TacticHybrid
	}
}

// loadPlan é a "carga alta": latência base alta com variação, que cresce com a sessão, e 503 ocasional.
func (t *Tactics) loadPlan(s *SessionState, plan ResponsePlan, n int) ResponsePlan {
	r := seeded(s.ID(), "load", strconv.Itoa(n))
	grow := time.Duration(min(n, 40)) * t.cfg.LoadLatency / 20
	l := min(t.cfg.LoadLatencyMax, time.Duration(float64(t.cfg.LoadLatency+grow)*(0.7+0.6*r.float64())))
	plan.Latency = max(plan.Latency, l)
	plan.DripBytesPerSecond = t.cfg.DripBytesPerSec
	if plan.ErrorStatus == 0 && r.float64() < t.cfg.LoadErrorRate {
		plan.ErrorStatus = 503
		plan.RetryAfter = time.Duration(2+r.intn(20)) * time.Second
	}
	return plan
}

// blindPlan é o oráculo cego: base alta mais o atraso pedido, quando a "condição" é verdadeira. A verdade sai da
// semente da sessão e do payload normalizado: o mesmo payload dá sempre a mesma resposta (o banco falso é coerente)
// e o que o atacante extrai bit a bit é um mundo inventado. Sem condição no payload, o atraso vale sempre, como num
// banco real.
func (t *Tactics) blindPlan(s *SessionState, p probe, plan ResponsePlan) (ResponsePlan, bool) {
	r := seeded(s.ID(), "blind", p.payload)
	truth := !p.conditional || r.bool()
	jitter := time.Duration(r.intn(400)) * time.Millisecond
	plan.Latency = t.cfg.BlindBase + jitter
	if truth {
		plan.Latency += min(p.delay, t.cfg.BlindMaxDelay)
	}
	plan.ErrorStatus, plan.RetryAfter, plan.DripBytesPerSecond = 0, 0, 0 // o oráculo precisa de tempo limpo
	return plan, truth
}

// dump é o caminhão de dados: muitas linhas falsas e coerentes (a mesma sessão e o mesmo payload devolvem as mesmas
// linhas), com canary em cada linha para atribuir o uso futuro (BK-V23). Nada real (BK-Z25).
func (t *Tactics) dump(s *SessionState, p probe, budget int) FakeResponse {
	r := seeded(s.ID(), "dump", p.payload)
	limit := min(t.cfg.DumpMaxBytes, max(1024, budget))
	rows := []any{}
	size := 0
	for i := range t.cfg.DumpRows {
		key := strconv.Itoa(i + 1)
		o := schema.NewObject()
		o.Set("id", 100000+r.intn(900000))
		o.Set("name", fakeName(seeded(s.ID(), "dump-name", p.payload, key)))
		o.Set("email", "user"+strconv.Itoa(1000+r.intn(9000))+"@"+t.data.ranges.EmailDomains[r.intn(len(t.data.ranges.EmailDomains))])
		o.Set("account", t.data.ranges.DigitsPrefix+strconv.Itoa(1_000_000+r.intn(8_999_999)))
		o.Set("balance", strconv.FormatFloat(float64(r.intn(5_000_000))/100, 'f', 2, 64))
		o.Set("password_hash", "$2b$12$"+t.mint.Mint(s.ID(), "dump\x00"+p.payload+"\x00"+key)+"0123456789abcdefghij")
		o.Set("api_key", t.mint.Mint(s.ID(), "dump-key\x00"+p.payload+"\x00"+key))
		line := len(schema.MustJSON(o)) + 1
		if size+line > limit-64 {
			break
		}
		size += line
		rows = append(rows, o)
	}
	out := schema.NewObject()
	out.Set("rows", rows)
	out.Set("count", len(rows))
	return jsonResponse(200, out, nil)
}

func fakeName(r *rng) string {
	part := func() string {
		var b strings.Builder
		for range 2 + r.intn(2) {
			b.WriteString(syllables[r.intn(len(syllables))])
		}
		return capitalize(b.String())
	}
	return part() + " " + part()
}
