// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/botauth"
	"possessiosec.com/possessio/go/server"
)

type fakeAgents struct {
	res   botauth.Result
	calls int
	last  botauth.Request
}

func (f *fakeAgents) Check(r botauth.Request) botauth.Result {
	f.calls++
	f.last = r
	return f.res
}

func agentsConfig(t *testing.T, block string) *Config {
	t.Helper()
	return flowConfig(t, `,"agents":`+block)
}

func agentsGate(t *testing.T, cfg *Config, v AgentVerifier, audit DecisionLog) *Gate {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clock := func() time.Time { return flowT0 }
	return NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &MemoryRegistry{}, server.AssertionKey{Kid: "t", Priv: priv},
		Options{Audit: audit, Agents: v})
}

func legacyReq() *CheckRequest {
	return &CheckRequest{RequestID: "r1", Method: "GET", RawPath: "/conta?x=1", Authority: "app.example.com",
		Headers: map[string][]string{"Signature-Agent": {`sig1="https://signer.example.com"`}}}
}

// BK-WBA01
func TestAgentsBlockParsing(t *testing.T) {
	c := flowConfig(t, "")
	if c.Agents.Mode != "off" {
		t.Fatalf("sem bloco deve ser off: %+v", c.Agents)
	}
	c = agentsConfig(t, `{"mode":"enforce","directory":"/d.json","refuseRoutes":["legacy"],"maxAgeSeconds":120}`)
	if c.Agents.Mode != "enforce" || !c.Agents.RefuseRoutes["legacy"] || c.Agents.MaxAge.Seconds() != 120 || c.Agents.Directory != "/d.json" {
		t.Fatalf("%+v", c.Agents)
	}
	for name, block := range map[string]string{
		"modo estranho":    `{"mode":"allow","directory":"/d"}`,
		"sem diretório":    `{"mode":"observe"}`,
		"rota que não há":  `{"mode":"enforce","directory":"/d","refuseRoutes":["nada"]}`,
		"idade grande":     `{"mode":"observe","directory":"/d","maxAgeSeconds":3600}`,
		"rota não texto":   `{"mode":"enforce","directory":"/d","refuseRoutes":[1]}`,
		"bloco não objeto": `"enforce"`,
	} {
		_, err := ParseConfig(strings.Replace(`{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},"defaultOrigin":"https://app.example.com","routes":[{"id":"legacy","match":"/**","backend":"legacy","mode":"off","owner":"lab","setAt":"2026-01-01T00:00:00Z","expiresAt":"2026-01-20T00:00:00Z"}],"agents":X}`, "X", block, 1), flowT0, nil)
		if !errors.Is(err, ErrConfig) {
			t.Fatalf("%s: aceitou (%v)", name, err)
		}
	}
}

// BK-WBA01
func TestAgentsOffNeverCallsTheVerifier(t *testing.T) {
	f := &fakeAgents{res: botauth.Result{Status: botauth.Verified, Agent: "https://signer.example.com"}}
	g := agentsGate(t, flowConfig(t, ""), f, nil)
	d := g.Check(legacyReq())
	if f.calls != 0 || d.Agent != nil {
		t.Fatalf("off chamou a conferência: %d %+v", f.calls, d.Agent)
	}
}

// BK-WBA01, BK-WBA09
func TestAgentsObserveOnlyTags(t *testing.T) {
	f := &fakeAgents{res: botauth.Result{Status: botauth.Verified, Agent: "https://signer.example.com"}}
	log := &memLog{}
	g := agentsGate(t, agentsConfig(t, `{"mode":"observe","directory":"/d","refuseRoutes":["legacy"]}`), f, log)
	d := g.Check(legacyReq())
	if !d.Forward || d.Agent == nil || d.Agent.Status != "verified" || d.Agent.Agent != "https://signer.example.com" {
		t.Fatalf("observe: %+v %+v", d, d.Agent)
	}
	if f.last.Authority != "app.example.com" || f.last.RawPath != "/conta?x=1" || f.last.Headers["signature-agent"] == nil {
		t.Fatalf("pedido à conferência: %+v", f.last)
	}
	if len(log.records) != 1 || log.records[0].AgentStatus != "verified" || log.records[0].Agent != "https://signer.example.com" {
		t.Fatalf("log: %+v", log.records)
	}
}

// BK-WBA01; ST-808
func TestAgentsEnforceRefusesOnlyListedRoutes(t *testing.T) {
	for _, st := range []botauth.Status{botauth.Verified, botauth.Invalid} {
		f := &fakeAgents{res: botauth.Result{Status: st, Agent: "https://signer.example.com", Reason: "X"}}
		g := agentsGate(t, agentsConfig(t, `{"mode":"enforce","directory":"/d","refuseRoutes":["legacy"]}`), f, nil)
		d := g.Check(legacyReq())
		if d.Forward || d.Status != 403 || d.Reason != "agent.REFUSED" || d.Agent == nil {
			t.Fatalf("%s: %+v", st, d)
		}
	}
	// pedido sem assinatura de agente passa como antes
	f := &fakeAgents{res: botauth.Result{Status: botauth.Absent}}
	g := agentsGate(t, agentsConfig(t, `{"mode":"enforce","directory":"/d","refuseRoutes":["legacy"]}`), f, nil)
	if d := g.Check(legacyReq()); !d.Forward || d.Agent != nil {
		t.Fatalf("ausente: %+v", d)
	}
	// rota fora da lista: só marca
	f = &fakeAgents{res: botauth.Result{Status: botauth.Verified, Agent: "https://signer.example.com"}}
	g = agentsGate(t, agentsConfig(t, `{"mode":"enforce","directory":"/d"}`), f, nil)
	if d := g.Check(legacyReq()); !d.Forward || d.Agent == nil {
		t.Fatalf("fora da lista: %+v", d)
	}
}

// A conferência nunca solta o que o núcleo recusou.
// BK-WBA01, BK-WBA10; ST-806
func TestAgentsNeverLoosen(t *testing.T) {
	f := &fakeAgents{res: botauth.Result{Status: botauth.Verified, Agent: "https://signer.example.com"}}
	cfg := agentsConfig(t, `{"mode":"enforce","directory":"/d"}`)
	g := agentsGate(t, cfg, f, nil)
	r := legacyReq()
	r.RawPath = "/a/../b%2f"
	if d := g.Check(r); d.Forward {
		t.Fatalf("soltou: %+v", d)
	}
}

// BK-WBA01
func TestAgentsNeedTheVerifier(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("subiu sem a conferência")
		}
	}()
	flowGate(t, agentsConfig(t, `{"mode":"observe","directory":"/d"}`), nil, nil)
}

// BK-WBA01, BK-WBA07
func TestAgentsReload(t *testing.T) {
	g := flowGate(t, flowConfig(t, ""), nil, nil)
	if err := g.Reload(agentsConfig(t, `{"mode":"observe","directory":"/d"}`)); !errors.Is(err, ErrConfig) {
		t.Fatalf("ligou sem conferência: %v", err)
	}
	g = agentsGate(t, agentsConfig(t, `{"mode":"observe","directory":"/d"}`), &fakeAgents{}, nil)
	if err := g.Reload(agentsConfig(t, `{"mode":"enforce","directory":"/d","refuseRoutes":["legacy"]}`)); err != nil {
		t.Fatalf("modo e rotas mudam na hora: %v", err)
	}
	if err := g.Reload(agentsConfig(t, `{"mode":"enforce","directory":"/outro"}`)); !errors.Is(err, ErrConfig) {
		t.Fatalf("diretório só na partida: %v", err)
	}
	if err := g.Reload(flowConfig(t, "")); err != nil {
		t.Fatalf("desligar vale na hora: %v", err)
	}
}

// BK-WBA09
func TestAgentAuditLine(t *testing.T) {
	l := &JSONDecisionLog{}
	line := l.line(DecisionRecord{Route: "r", AgentStatus: "invalid", Agent: "https://signer.example.com", AgentReason: "SIGNATURE"})
	for _, want := range []string{`"agent_status":"invalid"`, `"agent":"https://signer.example.com"`, `"agent_reason":"SIGNATURE"`} {
		if !strings.Contains(line, want) {
			t.Fatalf("falta %s em %s", want, line)
		}
	}
	if strings.Contains(l.line(DecisionRecord{Route: "r"}), "agent") {
		t.Fatal("linha sem agente mudou")
	}
}
