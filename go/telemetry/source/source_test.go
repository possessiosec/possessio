// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package source

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/deceive"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/guard"
	"possessiosec.com/possessio/go/server"
	"possessiosec.com/possessio/go/telemetry"
)

type rec struct {
	mu  sync.Mutex
	evs []telemetry.Raw
}

func (r *rec) Emit(e telemetry.Raw) {
	r.mu.Lock()
	r.evs = append(r.evs, e)
	r.mu.Unlock()
}

func (r *rec) all() []telemetry.Raw {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]telemetry.Raw(nil), r.evs...)
}

var now = time.Unix(1_800_000_000, 0)

func testGate(t *testing.T, log gate.DecisionLog) *gate.Gate {
	t.Helper()
	cfg, err := gate.ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},
"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"defaultOrigin":"https://api.example.com","routes":[]}`, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clock := func() time.Time { return now }
	return gate.NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &gate.MemoryRegistry{}, server.AssertionKey{Kid: "g", Priv: k},
		gate.Options{Audit: log})
}

func request() *gate.CheckRequest {
	return &gate.CheckRequest{RequestID: "r-9", Method: "get", RawPath: "/v1/x?cpf=12345678901", Authority: "api.example.com",
		Headers: map[string][]string{"authorization": {"Bearer eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.c2ln"},
			"dpop": {"eyJ0eXAiOiJkcG9wK2p3dCJ9.eyJodG0iOiJHRVQifQ.c2ln"}, "cookie": {"session=abc"}}}
}

// BK-T70: a decisão vira gate.decision, sem caminho, query, token, proof nem cookie; sub_hash vira pseudônimo.
func TestGateDecisionEvent(t *testing.T) {
	r := &rec{}
	g := testGate(t, Gate{Emit: r.Emit})
	g.Check(request())
	evs := r.all()
	if len(evs) != 1 {
		t.Fatalf("um evento por decisão: %d", len(evs))
	}
	e := evs[0]
	if e.Type != "gate.decision" || e.Outcome != "deny" || e.Reason == "" || e.Attrs["status"] != 401 || e.Attrs["method"] != "GET" ||
		e.Attrs["route"] != "default" || e.Attrs["config"] == "" {
		t.Fatalf("evento: %+v", e)
	}
	d := Gate{}.raw(gate.DecisionRecord{At: now, Decision: "monitor-allow", Status: 200, SubHash: "abc", Route: "pix"})
	if d.Outcome != "monitor_allow" || d.Attrs["sub"] != "abc" || d.Level != "info" {
		t.Fatalf("monitor-allow: %+v", d)
	}
	if x := (Gate{}).raw(gate.DecisionRecord{Decision: "deny", Status: 503}); x.Level != "warning" {
		t.Fatalf("503 é warning: %+v", x)
	}
}

type blocking struct{ c chan struct{} }

func (blocking) Name() string { return "stuck" }
func (b blocking) Offer(telemetry.Event) bool {
	<-b.c
	return true
}

// BK-T72
func TestGuardEvents(t *testing.T) {
	r := &rec{}
	gt := Guard{Emit: r.Emit}
	gt.Event(guard.Event{Kind: "contract_refused", Application: "app", Release: "1.2", Subject: "route", Detail: "param", Path: "/v1/items/{id}"})
	gt.Event(guard.Event{Kind: "x", Path: "/v1/items/9?debug=1"})
	gt.Latency("r", time.Millisecond)
	evs := r.all()
	if len(evs) != 2 || evs[0].Reason != "guard.contract_refused" || evs[0].Attrs["path"] != "/v1/items/{id}" {
		t.Fatalf("guard: %+v", evs)
	}
	if _, has := evs[1].Attrs["path"]; has {
		t.Fatal("caminho com query não sai")
	}
}

// BK-T71
func TestDeceiveEventsCarryNoFreeText(t *testing.T) {
	r := &rec{}
	Deceive{Emit: r.Emit}.Record(deceive.AuditEvent{At: now, Route: "pix", From: deceive.Monitor, To: deceive.Enforce,
		Reason: "incident 7: attacker 203.0.113.9 used canary", Actor: "op1", Alarm: true})
	e := r.all()[0]
	if e.Type != "deceive.mode_change" || e.Reason != "deceive.MONITOR_TO_ENFORCE" || e.Level != "alert" || e.Attrs["alarm"] != true {
		t.Fatalf("deceive: %+v", e)
	}
	for _, v := range e.Attrs {
		if s, ok := v.(string); ok && strings.Contains(s, "203.0.113.9") {
			t.Fatal("texto livre do motivo saiu")
		}
	}
}
