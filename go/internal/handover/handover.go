// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package handover lets a service of the suite be replaced with the next one already running beside it (S-0047,
// BK-OP61, BK-OP62). The one that leaves says so to the edge first, goes on answering while the edge moves away, ends
// what it has in hand and only then stops. The two of them never write one file at the same time: whoever holds the
// lock beside it writes, and the other keeps its lines in memory until it gets the lock.
package handover

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// Leave is how long a service goes on answering after it said it is leaving. It has to be longer than the edge takes
// to notice: two health checks (2 s apart, 1 s of timeout) and one DNS refresh.
const Leave = 6 * time.Second

// Finish is how long the requests in hand have to end. The longest the edge waits for one is below it.
const Finish = 5 * time.Second

// Drainer is the leaving side of one process. A nil Drainer serves until the listener closes, as before.
type Drainer struct {
	leave, finish time.Duration
	leaving       atomic.Bool
	stop          chan struct{}
	once          sync.Once
	https         []*http.Server
}

// New returns a Drainer that leaves when Stop is called.
func New(leave, finish time.Duration) *Drainer {
	return &Drainer{leave: leave, finish: finish, stop: make(chan struct{})}
}

// OnTerm returns a Drainer that leaves on SIGTERM or on an interrupt. A second signal ends the process at once.
func OnTerm() *Drainer {
	d := New(Leave, Finish)
	c := make(chan os.Signal, 2)
	signal.Notify(c, syscall.SIGTERM, os.Interrupt)
	go func() {
		<-c
		d.Stop()
		<-c
		os.Exit(1)
	}()
	return d
}

// HTTP adds srv to what ends with the requests in hand. Call it before Serve.
func (d *Drainer) HTTP(srv *http.Server) { d.https = append(d.https, srv) }

// Stop starts leaving.
func (d *Drainer) Stop() {
	d.once.Do(func() {
		d.leaving.Store(true)
		close(d.stop)
	})
}

// Ready says whether new requests should still come here.
func (d *Drainer) Ready() bool { return d == nil || !d.leaving.Load() }

// Serve runs g with the standard gRPC health service. It returns nil after a drain that Stop started, and the error of
// the server otherwise.
func (d *Drainer) Serve(g *grpc.Server, lis net.Listener) error {
	if d == nil {
		return g.Serve(lis)
	}
	hs := health.NewServer()
	healthpb.RegisterHealthServer(g, hs)
	failed := make(chan error, 1)
	go func() { failed <- g.Serve(lis) }()
	select {
	case err := <-failed:
		return err
	case <-d.stop:
	}
	hs.Shutdown() // NOT_SERVING from here on
	select {
	case err := <-failed:
		return err
	case <-time.After(d.leave):
	}
	ctx, cancel := context.WithTimeout(context.Background(), d.finish)
	defer cancel()
	var hands sync.WaitGroup
	for _, srv := range d.https {
		hands.Go(func() { _ = srv.Shutdown(ctx) }) // out of time: the process ends anyway
	}
	done := make(chan struct{})
	go func() { g.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		g.Stop()
		<-done
	}
	hands.Wait()
	return nil
}

// Lock is the right to write one file.
type Lock struct{ f *os.File }

// Release gives the right away. Safe on nil.
func (l *Lock) Release() {
	if l != nil && l.f != nil {
		_ = l.f.Close() // closing drops the lock
	}
}

// Acquire waits for the lock at path until ctx ends. wait is how often it tries again.
func Acquire(ctx context.Context, path string, wait time.Duration) (*Lock, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		ok, err := tryLock(f)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		if ok {
			return &Lock{f}, nil
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}
