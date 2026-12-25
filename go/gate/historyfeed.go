// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bufio"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"possessiosec.com/possessio/go/history/norm"
)

// HistoryFeed escreve o feed de histórico (device-history.md §2, BK-DH19): por decisão, o id do pedido, o caminho
// normalizado e os nomes da query, nunca valores. O log de decisão continua sem caminho (BK-S4). A escrita roda numa
// goroutine com fila limitada: fila cheia ou erro de escrita contam em Dropped, e o pedido nunca espera.
type HistoryFeed struct {
	ch      chan string
	w       *bufio.Writer
	done    chan struct{}
	once    sync.Once
	Dropped atomic.Uint64
}

// NewHistoryFeed começa a goroutine de escrita.
func NewHistoryFeed(w io.Writer, queue int) *HistoryFeed {
	return NewHistoryFeedFrom(func() io.Writer { return w }, queue)
}

// NewHistoryFeedFrom só pede o destino na goroutine de escrita, como NewJSONDecisionLogFrom (BK-OP62).
func NewHistoryFeedFrom(open func() io.Writer, queue int) *HistoryFeed {
	f := &HistoryFeed{ch: make(chan string, queue), done: make(chan struct{})}
	go func() {
		f.w = bufio.NewWriter(open())
		f.loop()
	}()
	return f
}

// Offer enfileira sem bloquear. path é o caminho sem a query; names são os nomes dos parâmetros.
func (f *HistoryFeed) Offer(rid, path string, names []string) {
	p, n := norm.Split(norm.Path(path, names))
	select {
	case f.ch <- norm.FeedLine(rid, p, n):
	default:
		f.Dropped.Add(1)
	}
}

// Close escreve o que está na fila e para.
func (f *HistoryFeed) Close() {
	f.once.Do(func() { close(f.ch) })
	<-f.done
}

func (f *HistoryFeed) loop() {
	defer close(f.done)
	for line := range f.ch {
		if _, err := f.w.WriteString(line + "\n"); err != nil {
			f.Dropped.Add(1)
		}
		if len(f.ch) == 0 {
			if err := f.w.Flush(); err != nil {
				f.Dropped.Add(1)
			}
		}
	}
	if err := f.w.Flush(); err != nil {
		f.Dropped.Add(1)
	}
}

// feedHistory manda a decisão ao feed. Falha aqui nunca muda a decisão (BK-DH19).
func (g *Gate) feedHistory(e *eval) {
	if g.feed == nil || e.req == nil || e.req.RequestID == "" {
		return
	}
	defer func() { _ = recover() }()
	path, query, _ := strings.Cut(e.req.RawPath, "?")
	if e.path != "" {
		path = e.path
	}
	g.feed.Offer(e.req.RequestID, path, norm.QueryNames(query))
}
