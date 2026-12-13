// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"container/list"
	"time"
)

// tracker guarda, por chave (sessão ou origem), os passos vistos dentro da janela. Memória limitada:
// no máximo maxKeys chaves (a mais antiga sai) e maxSteps passos por chave.
type tracker struct {
	window   time.Duration
	maxKeys  int
	maxSteps int
	byKey    map[string]*list.Element
	order    *list.List // frente = usada há mais tempo
}

type trackEntry struct {
	key    string
	seen   map[string]time.Time
	misses map[string]time.Time // passos que geraram sinal médio, para o agravamento
	recent [recentSteps]stepAt  // últimos passos, o mais novo primeiro (transição e abas paralelas)
	reps   map[string]*repRun   // repetição de cada passo na janela corrente
}

// recentSteps é quantos passos anteriores contam para decidir entre transição rara e aba paralela.
const recentSteps = 3

func newTracker(window time.Duration, maxKeys, maxSteps int) *tracker {
	return &tracker{window: window, maxKeys: maxKeys, maxSteps: maxSteps, byKey: map[string]*list.Element{}, order: list.New()}
}

func (t *tracker) entry(key string, create bool) *trackEntry {
	if el, ok := t.byKey[key]; ok {
		t.order.MoveToBack(el)
		return el.Value.(*trackEntry)
	}
	if !create {
		return nil
	}
	if len(t.byKey) >= t.maxKeys {
		old := t.order.Front()
		delete(t.byKey, old.Value.(*trackEntry).key)
		t.order.Remove(old)
	}
	en := &trackEntry{key: key, seen: map[string]time.Time{}, misses: map[string]time.Time{}}
	t.byKey[key] = t.order.PushBack(en)
	return en
}

// has diz se a chave viu o passo dentro da janela que termina em now.
func (t *tracker) has(key, step string, now time.Time) bool {
	en := t.entry(key, false)
	if en == nil {
		return false
	}
	at, ok := en.seen[step]
	return ok && now.Sub(at) <= t.window
}

// steps devolve os passos vistos pela chave dentro da janela.
func (t *tracker) steps(key string, now time.Time) []string {
	en := t.entry(key, false)
	if en == nil {
		return nil
	}
	out := make([]string, 0, len(en.seen))
	for s, at := range en.seen {
		if now.Sub(at) <= t.window {
			out = append(out, s)
		}
	}
	return out
}

func (t *tracker) record(key, step string, now time.Time) {
	en := t.entry(key, true)
	if _, ok := en.seen[step]; !ok && len(en.seen) >= t.maxSteps {
		var oldest string
		var at time.Time
		for s, x := range en.seen {
			if oldest == "" || x.Before(at) {
				oldest, at = s, x
			}
		}
		delete(en.seen, oldest)
	}
	en.seen[step] = now
}

// advance anota o passo como o mais recente e devolve os passos anteriores dentro da janela (o mais novo
// primeiro) e quantas vezes a chave repetiu este passo na janela corrente.
func (t *tracker) advance(key, step string, now time.Time) (prev [recentSteps]stepAt, np, reps int) {
	en := t.entry(key, true)
	for _, r := range en.recent {
		if r.step == "" || now.Sub(r.at) > t.window {
			break
		}
		prev[np] = r
		np++
	}
	if en.recent[0].step != step {
		copy(en.recent[1:], en.recent[:recentSteps-1])
	}
	en.recent[0] = stepAt{step, now}
	if en.reps == nil {
		en.reps = map[string]*repRun{}
	}
	run := en.reps[step]
	if run == nil || now.Sub(run.first) > t.window {
		if run == nil && len(en.reps) >= t.maxSteps {
			for s, r := range en.reps {
				if now.Sub(r.first) > t.window {
					delete(en.reps, s)
				}
			}
			if len(en.reps) >= t.maxSteps {
				return prev, np, 0 // sessão com passos demais: não conta repetição nova (o teto de memória vale mais)
			}
		}
		run = &repRun{first: now}
		en.reps[step] = run
	}
	run.n++
	return prev, np, run.n
}

// miss anota um sinal médio e devolve quantos passos distintos da chave já geraram sinal na janela.
func (t *tracker) miss(key, step string, now time.Time) int {
	en := t.entry(key, true)
	en.misses[step] = now
	n := 0
	for s, at := range en.misses {
		if now.Sub(at) > t.window {
			delete(en.misses, s)
			continue
		}
		n++
	}
	return n
}

// keys devolve as chaves de um evento: a da sessão (se houver) e a da origem dentro da classe.
// A da origem cobre sessão que expirou, aba nova e o primeiro pedido antes do cookie.
func keys(e Event, originFallback bool) []string {
	var k []string
	if e.Session != "" {
		k = append(k, "s:"+e.Session)
	}
	if e.Session == "" || originFallback {
		k = append(k, "o:"+e.Origin+"|"+Class(e))
	}
	return k
}
