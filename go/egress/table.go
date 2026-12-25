// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"container/list"
	"sync"
	"time"
)

// table is a bounded map with expiry (BK-QC12, BK-QC33): at most max entries, the oldest written evicted first.
type table struct {
	mu    sync.Mutex
	max   int
	m     map[string]*list.Element
	order *list.List
	gen   uint64 // changes whenever an entry comes or goes
}

type tentry struct {
	key   string
	value string
	exp   time.Time
}

func newTable(max int) *table {
	return &table{max: max, m: map[string]*list.Element{}, order: list.New()}
}

func (t *table) put(key, value string, exp time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.m[key]; ok {
		t.order.Remove(e)
		delete(t.m, key)
	}
	for len(t.m) >= t.max {
		f := t.order.Front()
		t.order.Remove(f)
		delete(t.m, f.Value.(*tentry).key)
	}
	t.m[key] = t.order.PushBack(&tentry{key, value, exp})
	t.gen++
}

func (t *table) get(key string, now time.Time) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[key]
	if !ok {
		return "", false
	}
	en := e.Value.(*tentry)
	if !now.Before(en.exp) {
		t.order.Remove(e)
		delete(t.m, key)
		t.gen++
		return "", false
	}
	return en.value, true
}

// expire drops the oldest entries that are past their deadline and returns the generation of the table.
func (t *table) expire(now time.Time) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	for e := t.order.Front(); e != nil; e = t.order.Front() {
		en := e.Value.(*tentry)
		if now.Before(en.exp) {
			break
		}
		t.order.Remove(e)
		delete(t.m, en.key)
		t.gen++
	}
	return t.gen
}

func (t *table) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}
