// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package handover

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// BK-OP61: who leaves says NOT_SERVING while it still answers, then stops without an error.
func TestDrainSaysSoAndStillAnswers(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := New(400*time.Millisecond, time.Second)
	done := make(chan error, 1)
	go func() { done <- d.Serve(grpc.NewServer(), lis) }()
	cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()
	h := healthpb.NewHealthClient(cc)
	check := func() healthpb.HealthCheckResponse_ServingStatus {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, err := h.Check(ctx, &healthpb.HealthCheckRequest{}, grpc.WaitForReady(true))
		if err != nil {
			t.Fatal(err)
		}
		return r.Status
	}
	if s := check(); s != healthpb.HealthCheckResponse_SERVING || !d.Ready() {
		t.Fatalf("before: %v", s)
	}
	d.Stop()
	d.Stop() // twice is once
	if d.Ready() {
		t.Fatal("ready while leaving")
	}
	time.Sleep(50 * time.Millisecond)
	if s := check(); s != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("leaving: %v", s)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
}

func TestServeWithoutDrainer(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = lis.Close()
	var d *Drainer
	if !d.Ready() || d.Serve(grpc.NewServer(), lis) == nil || New(1, 1).Serve(grpc.NewServer(), lis) == nil {
		t.Fatal("a closed listener has to be an error")
	}
}

// BK-OP62: the second one waits, gets the lock when the first leaves, and gives up when told to.
func TestLockHandsOver(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	a, err := Acquire(context.Background(), p, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := Acquire(ctx, p, time.Millisecond); err == nil {
		t.Fatal("two writers at once")
	}
	got := make(chan *Lock, 1)
	go func() {
		b, _ := Acquire(context.Background(), p, time.Millisecond)
		got <- b
	}()
	a.Release()
	select {
	case b := <-got:
		if b == nil {
			t.Fatal("not acquired")
		}
		b.Release()
	case <-time.After(5 * time.Second):
		t.Fatal("never handed over")
	}
	if _, err := Acquire(context.Background(), filepath.Join(t.TempDir(), "no", "dir"), time.Millisecond); err == nil {
		t.Fatal("missing directory accepted")
	}
	(*Lock)(nil).Release()
}
