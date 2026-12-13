// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"time"

	"possessiosec.com/possessio/go/botauth"
)

// AgentsConfig é o bloco "agents" de possessio-gate.json: agentes de IA que assinam os pedidos (Web Bot Auth,
// S-0058). off (padrão) não confere nada; observe só marca a decisão e o log; enforce também recusa, com 403
// agent.REFUSED, os agentes (conferidos ou não) nas rotas de RefuseRoutes. Agente conferido nunca ganha passagem
// que o núcleo recusou: a conferência só identifica ou restringe.
type AgentsConfig struct {
	Mode         string          // off, observe ou enforce
	Directory    string          // arquivo local com as chaves dos agentes (só na partida)
	RefuseRoutes map[string]bool // ids de rota em que agente não entra (só em enforce)
	MaxAge       time.Duration   // idade máxima da assinatura (só na partida)
}

// AgentVerifier confere a assinatura de agente de um pedido (botauth.Verifier).
type AgentVerifier interface {
	Check(botauth.Request) botauth.Result
}

// AgentSignal é o que a conferência achou, anexado à decisão e ao log. nil quando o pedido não diz ser agente.
type AgentSignal struct {
	Status, Agent, Reason string
}

// parseAgents lê o bloco "agents". Bloco ausente é off; qualquer erro recusa a configuração inteira (BK-X6).
func parseAgents(root map[string]any, routes []*Route) (AgentsConfig, error) {
	c := AgentsConfig{Mode: "off", RefuseRoutes: map[string]bool{}, MaxAge: 5 * time.Minute}
	v, has := root["agents"]
	if !has {
		return c, nil
	}
	a, ok := v.(map[string]any)
	if !ok {
		return c, cerr("AGENTS", "agents precisa ser objeto")
	}
	r := &reader{}
	if m := r.str(a, "mode", false); m != "" {
		c.Mode = m
	}
	c.Directory = r.str(a, "directory", false)
	if n, ok := r.num(a, "maxAgeSeconds"); ok {
		c.MaxAge = time.Duration(n) * time.Second
	}
	known := map[string]bool{"default": true}
	for _, rt := range routes {
		known[rt.ID] = true
	}
	for _, x := range r.list(a, "refuseRoutes") {
		id, ok := x.(string)
		if !ok || !known[id] {
			return c, cerr("AGENTS", "agents.refuseRoutes só aceita ids de rota existentes")
		}
		c.RefuseRoutes[id] = true
	}
	switch {
	case r.err != nil:
		return c, r.err
	case c.Mode != "off" && c.Mode != "observe" && c.Mode != "enforce":
		return c, cerr("AGENTS_MODE", "agents.mode aceita off, observe ou enforce")
	case c.Mode != "off" && c.Directory == "":
		return c, cerr("AGENTS", "agents ligado exige o arquivo do diretório de chaves")
	case c.MaxAge < 10*time.Second || c.MaxAge > 5*time.Minute:
		return c, cerr("AGENTS", "agents.maxAgeSeconds entre 10 e 300")
	}
	return c, nil
}

// observeAgent confere a assinatura de agente e, em enforce, recusa o agente nas rotas listadas. Só roda com o
// bloco ligado; nunca transforma recusa em passagem.
func (g *Gate) observeAgent(e *eval, d Decision) Decision {
	if g.agents == nil || e.cfg == nil || e.cfg.Agents.Mode == "off" || e.req == nil {
		return d
	}
	res := g.agents.Check(botauth.Request{Method: e.req.Method, Authority: e.req.Authority, RawPath: e.req.RawPath, Headers: e.req.Headers})
	if res.Status == botauth.Absent || res.Status == "" {
		return d
	}
	sig := &AgentSignal{Status: string(res.Status), Agent: res.Agent, Reason: res.Reason}
	if d.Forward && e.cfg.Agents.Mode == "enforce" && e.route != nil && e.cfg.Agents.RefuseRoutes[e.route.ID] {
		d = g.deny(e, "agent.REFUSED", 403, nil)
	}
	d.Agent = sig
	return d
}
