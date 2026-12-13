// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package budget limits how fast the sensor reads the host's disk (BK-N22).
package budget

import (
	"io"
	"sync"
	"time"
)

// Clock is injectable so tests do not sleep.
type Clock interface {
	Now() time.Time
	Sleep(time.Duration)
}

type realClock struct{}

func (realClock) Now() time.Time        { return time.Now() }
func (realClock) Sleep(d time.Duration) { time.Sleep(d) }

// RealClock is the wall clock.
var RealClock Clock = realClock{}

// Limiter paces reads to a byte rate. Idle time is not saved up as a burst.
type Limiter struct {
	mu   sync.Mutex
	rate float64 // bytes per second; 0 means unlimited
	next time.Time
	clk  Clock
}

// NewLimiter returns a limiter of bytesPerSecond (0 = unlimited).
func NewLimiter(bytesPerSecond int64, clk Clock) *Limiter {
	if clk == nil {
		clk = RealClock
	}
	return &Limiter{rate: float64(bytesPerSecond), clk: clk}
}

// Wait blocks until n more bytes may be read.
func (l *Limiter) Wait(n int) {
	if l == nil || l.rate <= 0 || n <= 0 {
		return
	}
	l.mu.Lock()
	now := l.clk.Now()
	if l.next.Before(now) {
		l.next = now
	}
	start := l.next
	l.next = l.next.Add(time.Duration(float64(n) / l.rate * float64(time.Second)))
	l.mu.Unlock()
	if d := start.Sub(now); d > 0 {
		l.clk.Sleep(d)
	}
}

// Reader wraps r so that every read is paid for before it is returned.
func (l *Limiter) Reader(r io.Reader) io.Reader { return &reader{r: r, l: l} }

type reader struct {
	r io.Reader
	l *Limiter
}

const chunk = 64 << 10

func (r *reader) Read(p []byte) (int, error) {
	if len(p) > chunk {
		p = p[:chunk]
	}
	n, err := r.r.Read(p)
	r.l.Wait(n)
	return n, err
}
