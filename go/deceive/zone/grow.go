// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Crescimento do vocabulário pelo tráfego (BK-Z87, BK-Z88). A base falsa nasce do que a instalação colheu e depois
// aprende com o uso real: cada pedido legítimo que a aplicação atendeu com 200 traz nomes (segmentos do caminho e
// nomes de parâmetro, nunca valores). O mesmo vale para o access.log, que basta sozinho quando a instalação entra
// sob ataque e ainda não há esquema nem varredura. Um nome novo vira palavra do catálogo depois de visto várias vezes
// (por acertos) ou, se o tráfego é fraco, no passo seguinte do relógio (por tempo).
//
// Três travas: (1) só ensina quem não foi apontado pelo WAF, pelo gate ou pelo desvio, senão o atacante envenena o
// vocabulário mandando pedidos com as palavras que quiser; (2) só nomes, filtrados como na colheita; (3) só cresce
// por acréscimo: as palavras novas entram no fim e criam tabelas novas no fim do catálogo, então tudo o que um
// atacante já viu continua igual.

// GrowConfig regula o crescimento.
type GrowConfig struct {
	MinHits    int           // acertos para promover uma palavra
	MinSources int           // origens distintas exigidas: valor de um usuário só (nome na rota) não entra
	Every      time.Duration // passo por tempo: promove o que tiver pelo menos 1 acerto há mais que isso
	MaxStep    int           // palavras por passo
	MaxWords   int           // teto de palavras crescidas
	PerWord    int           // tabelas novas no catálogo por palavra crescida
}

// DefaultGrowConfig devolve a configuração padrão: 5 acertos de 3 origens, ou 1 hora (ainda com 3 origens); 16 por passo; até 400 palavras; 3 tabelas cada.
func DefaultGrowConfig() GrowConfig {
	return GrowConfig{MinHits: 5, MinSources: 3, Every: time.Hour, MaxStep: 16, MaxWords: 400, PerWord: 3}
}

type grower struct {
	mu      sync.RWMutex
	cfg     GrowConfig
	known   map[string]bool
	pending map[string]int
	first   map[string]time.Time
	sources map[string]map[string]bool
	grown   []string
}

func (f *Flavor) initGrow() {
	f.g = &grower{cfg: DefaultGrowConfig(), known: map[string]bool{}, pending: map[string]int{}, first: map[string]time.Time{}, sources: map[string]map[string]bool{}}
	for _, w := range f.Topics {
		f.g.known[w] = true
	}
	for _, w := range f.Words {
		f.g.known[w] = true
	}
}

// SetGrowConfig troca a regra de crescimento.
func (f *Flavor) SetGrowConfig(c GrowConfig) {
	f.g.mu.Lock()
	defer f.g.mu.Unlock()
	f.g.cfg = c
}

// Restore recoloca as palavras crescidas de antes (persistidas pela instalação), na mesma ordem: o catálogo depois
// de reiniciar é o mesmo que o atacante já tinha visto.
func (f *Flavor) Restore(grown []string) {
	f.g.mu.Lock()
	defer f.g.mu.Unlock()
	for _, w := range grown {
		w = singular(strings.ToLower(w))
		if acceptable(w) && !f.g.known[w] && len(f.g.grown) < f.g.cfg.MaxWords {
			f.g.known[w] = true
			f.g.grown = append(f.g.grown, w)
		}
	}
}

// Grown devolve as palavras crescidas, em ordem de entrada (para persistir).
func (f *Flavor) Grown() []string {
	f.g.mu.RLock()
	defer f.g.mu.RUnlock()
	return append([]string(nil), f.g.grown...)
}

// Observe anota um pedido real. trusted é falso para origem apontada pelo WAF, pelo gate ou pelo desvio: esse pedido
// não ensina nada. Só status 200 conta. Do caminho, só os segmentos; da query, só os nomes dos parâmetros.
func (f *Flavor) Observe(source, path string, status int, trusted bool, now time.Time) {
	if !trusted || status != 200 {
		return
	}
	p, q, _ := strings.Cut(path, "?")
	var names []string
	for _, s := range strings.Split(p, "/") {
		if u, err := url.PathUnescape(s); err == nil {
			s = u
		}
		names = append(names, splitWords(s)...)
	}
	for _, kv := range strings.Split(q, "&") {
		k, _, _ := strings.Cut(kv, "=")
		names = append(names, splitWords(k)...)
	}
	f.g.mu.Lock()
	defer f.g.mu.Unlock()
	for _, w := range names {
		w = singular(strings.ToLower(w))
		if !acceptable(w) || f.g.known[w] {
			continue
		}
		if f.g.pending[w] == 0 {
			if len(f.g.pending) >= 4096 {
				continue
			}
			f.g.first[w] = now
		}
		f.g.pending[w]++
		if f.g.sources[w] == nil {
			f.g.sources[w] = map[string]bool{}
		}
		if len(f.g.sources[w]) < 16 {
			f.g.sources[w][source] = true
		}
	}
	f.growLocked(now)
}

// Tick é o passo por tempo, para quando o tráfego é fraco.
func (f *Flavor) Tick(now time.Time) {
	f.g.mu.Lock()
	defer f.g.mu.Unlock()
	f.growLocked(now)
}

func (f *Flavor) growLocked(now time.Time) {
	g := f.g
	var ready []string
	for w, n := range g.pending {
		if len(g.sources[w]) < g.cfg.MinSources {
			continue
		}
		if n >= g.cfg.MinHits || (g.cfg.Every > 0 && now.Sub(g.first[w]) >= g.cfg.Every) {
			ready = append(ready, w)
		}
	}
	// ordem estável: mais acertos primeiro, depois alfabética
	sortWords(ready, g.pending)
	n := min(len(ready), g.cfg.MaxStep, g.cfg.MaxWords-len(g.grown))
	for _, w := range ready[:max(n, 0)] {
		g.grown = append(g.grown, w)
		g.known[w] = true
		delete(g.pending, w)
		delete(g.first, w)
		delete(g.sources, w)
	}
}

func sortWords(ws []string, n map[string]int) {
	for i := 1; i < len(ws); i++ {
		for j := i; j > 0; j-- {
			a, b := ws[j-1], ws[j]
			if n[a] > n[b] || (n[a] == n[b] && a < b) {
				break
			}
			ws[j-1], ws[j] = b, a
		}
	}
}

// vocab devolve as palavras do catálogo: a base e, depois dela, as crescidas. A fatia só cresce no fim.
func (f *Flavor) vocab() (base, grown []string, perWord int) {
	f.g.mu.RLock()
	defer f.g.mu.RUnlock()
	return f.Topics, f.g.grown[:len(f.g.grown):len(f.g.grown)], f.g.cfg.PerWord
}

// reAccess lê a linha do access.log nos formatos common e combined: origem, método, caminho e status.
var reAccess = regexp.MustCompile(`^(\S+) \S+ \S+ \[[^\]]*\] "([A-Z]{3,7}) (\S+) [^"]*" ([0-9]{3}) `)

// ObserveLog anota uma linha do access.log. flagged diz se a origem foi apontada (WAF, gate, desvio).
func (f *Flavor) ObserveLog(line string, flagged func(source string) bool, now time.Time) {
	m := reAccess.FindStringSubmatch(line)
	if m == nil {
		return
	}
	st, _ := strconv.Atoi(m[4])
	f.Observe(m[1], m[3], st, flagged == nil || !flagged(m[1]), now)
}

// ParseAccessLog devolve os caminhos de linhas com status 200 de origens não apontadas, para HarvestInput.Paths
// (modo sob ataque: a instalação só tem o log).
func ParseAccessLog(lines []string, flagged func(source string) bool) []string {
	var out []string
	for _, l := range lines {
		m := reAccess.FindStringSubmatch(l)
		if m == nil || m[4] != "200" || (flagged != nil && flagged(m[1])) {
			continue
		}
		out = append(out, m[3])
	}
	return out
}
