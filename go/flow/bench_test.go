// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// benchEvents gera tráfego de muitas sessões percorrendo o caminho aprendido, para medir o custo de Observe.
func benchEvents(sessions int) []Event {
	steps := []struct {
		m, p   string
		params []string
	}{{"GET", "/home", nil}, {"GET", "/transfer", nil}, {"POST", "/transfer", []string{"to", "amount"}}, {"GET", "/conta/123/extrato", nil}}
	out := make([]Event, 0, sessions*len(steps))
	for i := 0; i < sessions; i++ {
		o, s := fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), fmt.Sprintf("s%d", i)
		for j, st := range steps {
			out = append(out, ev(i+j, o, s, st.m, st.p, st.params...))
		}
	}
	return out
}

func benchModel(b *testing.B) Model {
	b.Helper()
	m, err := Learn(corpus(60), lab())
	if err != nil {
		b.Fatal(err)
	}
	return m
}

// BenchmarkObserve: custo de um pedido, uma goroutine.
func BenchmarkObserve(b *testing.B) {
	s := NewScorer(benchModel(b), 30*time.Minute, true, 100_000, 3)
	evs := benchEvents(20_000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Observe(evs[i%len(evs)])
	}
}

// BenchmarkObserveParallel: custo sob concorrência, como no gate (um pedido por goroutine).
func BenchmarkObserveParallel(b *testing.B) {
	s := NewScorer(benchModel(b), 30*time.Minute, true, 100_000, 3)
	evs := benchEvents(20_000)
	var n atomic.Int32
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := int(n.Add(1)) * 7919 // cada goroutine começa num ponto diferente, sem contador compartilhado
		for pb.Next() {
			s.Observe(evs[i%len(evs)])
			i++
		}
	})
}
