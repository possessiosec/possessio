// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"reflect"
	"sort"
	"time"

	"possessiosec.com/possessio/go/server"
)

// engines são as peças que o gate monta a partir da configuração (prova DPoP, token, JWKS do IdP, asserção).
// Ficam presas à Config em uso, para que cada requisição veja uma configuração só, inteira (BK-X6).
type engines struct {
	proofs     *server.Validator
	tokens     *server.TokenVerifier
	jwks       *server.JwksResolver
	signer     *server.ContextSigner
	jwksSource string
}

// jwksSource identifica de onde vem o JWKS do IdP; o resolvedor (e o cache dele) é reaproveitado enquanto a fonte
// não muda.
func (g *Gate) jwksSource(cfg *Config) string {
	switch {
	case g.fetch != nil:
		return "options"
	case cfg.JwksInline != "":
		return "inline:" + cfg.JwksInline
	}
	return "uri:" + cfg.JwksURI
}

func (g *Gate) engines(cfg *Config, prev *engines) *engines {
	src := g.jwksSource(cfg)
	var jwks *server.JwksResolver
	if prev != nil && prev.jwksSource == src {
		jwks = prev.jwks
	} else {
		fetch := g.fetch
		if fetch == nil {
			fetch = DefaultJwksFetch(cfg)
		}
		jwks = server.NewJwksResolver(fetch, 30*time.Second, g.clock)
	}
	return &engines{
		proofs: server.NewValidator(server.ValidatorConfig{Clock: g.clock, MaxAge: cfg.MaxAge, ClockSkew: cfg.Skew, Replay: g.replay, Algs: cfg.ProofAlgs}),
		tokens: &server.TokenVerifier{Keys: jwks, Issuer: cfg.TokenIssuer, Audience: cfg.TokenAudience, Clock: g.clock, Skew: cfg.Skew,
			Algs: cfg.TokenAlgs},
		jwks:       jwks,
		signer:     &server.ContextSigner{Key: g.key, Issuer: cfg.Issuer, Lifetime: cfg.AssertionLifetime, Clock: g.clock},
		jwksSource: src,
	}
}

// eng são os motores da configuração que a requisição carregou.
func (g *Gate) eng(e *eval) *engines {
	if e != nil && e.cfg != nil && e.cfg.eng != nil {
		return e.cfg.eng
	}
	return g.base
}

// AssertionJWKS é o JWKS público da chave da asserção, para o listener interno (BK-X12).
func (g *Gate) AssertionJWKS() string { return g.key.PublicJWKS() }

// Registry é o cadastro de leitura do gate.
func (g *Gate) Registry() Registry { return g.registry }

// Observe põe uma observação de vínculo na fila do gate (BK-A33), fora do caminho da requisição.
func (g *Gate) Observe(o Observation) { g.observer.Offer(o) }

// Reload troca a configuração inteira pela de um arquivo novo, de forma atômica e sem reiniciar (BK-X6): cada
// requisição vê a configuração antiga ou a nova, nunca uma mistura. next já passou por ParseConfig. A recarga é
// recusada, mantendo a configuração atual, quando uma rota exige um módulo que não está registrado, ou quando
// muda um bloco que só vale na partida (challenge, que monta o desafio, e flow em monitor, que carrega o modelo
// aprovado; desligar o flow vale na hora): config.RESTART_REQUIRED.
func (g *Gate) Reload(next *Config) error {
	cur := g.cfg.Load()
	if err := checkModules(next, g.mods); err != nil {
		return cerr("MODULE_MISSING", err.Error())
	}
	if requiredModules(next)["reonboard"] && g.browser == nil {
		return cerr("MODULE_MISSING", "rota exige o módulo reonboard, que não foi registrado")
	}
	if !reflect.DeepEqual(cur.Challenge, next.Challenge) {
		return cerr("RESTART_REQUIRED", "o bloco challenge só muda reiniciando o gate")
	}
	// desligar o sinal de caminho vale na hora; ligar ou mudar o monitor carrega o modelo aprovado, só na partida
	if !reflect.DeepEqual(cur.Flow, next.Flow) && next.Flow.Mode == "monitor" {
		return cerr("RESTART_REQUIRED", "ligar ou mudar o bloco flow só reiniciando o gate")
	}
	// agentes (S-0058): modo e rotas mudam na hora; ligar sem a conferência, ou trocar o diretório ou a idade
	// máxima, que a conferência carregou na partida, só reiniciando
	if next.Agents.Mode != "off" {
		if g.agents == nil {
			return cerr("MODULE_MISSING", "agents ligado exige a conferência de agentes, que não foi registrada")
		}
		if cur.Agents.Mode != "off" && (cur.Agents.Directory != next.Agents.Directory || cur.Agents.MaxAge != next.Agents.MaxAge) {
			return cerr("RESTART_REQUIRED", "trocar o diretório ou a idade máxima dos agentes só reiniciando o gate")
		}
	}
	prev := cur.eng
	if prev == nil {
		prev = g.base
	}
	n := *next
	n.eng = g.engines(&n, prev)
	g.cfg.Store(&n)
	return nil
}

// ModeChange é a troca do modo efetivo de uma rota numa recarga, para a auditoria (quem, quando, antes e depois).
type ModeChange struct {
	Route, From, To, ChangedBy, Owner string
	ExpiresAt                         time.Time // zero sem prazo
}

// ModeChanges compara os modos efetivos em now. Rota nova vem de "absent"; rota removida vai para "absent"
// (a rota padrão, em enforce, passa a cobrir o caminho).
func ModeChanges(before, after *Config, now time.Time) []ModeChange {
	old := map[string]*Route{}
	for _, r := range before.Routes {
		old[r.ID] = r
	}
	var out []ModeChange
	for _, r := range after.Routes {
		from := "absent"
		if o, ok := old[r.ID]; ok {
			from = o.effective(now)
			delete(old, r.ID)
		}
		if to := r.effective(now); from != to {
			c := ModeChange{Route: r.ID, From: from, To: to, ChangedBy: r.ChangedBy, Owner: r.Owner}
			if r.Mode != "" && r.Mode != "enforce" {
				c.ExpiresAt = r.ExpiresAt
			}
			out = append(out, c)
		}
	}
	for id, o := range old {
		out = append(out, ModeChange{Route: id, From: o.effective(now), To: "absent"})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Route < out[j].Route })
	return out
}

// ModeAlarms são os alarmes de prazo de modo relaxado (BK-X4): "expires-7d" na última semana antes de expiresAt e
// "expires-1d" no último dia, por rota.
func (c *Config) ModeAlarms(now time.Time) map[string]string {
	out := map[string]string{}
	for _, r := range c.Routes {
		if r.effective(now) == "enforce" {
			continue
		}
		switch left := r.ExpiresAt.Sub(now); {
		case left <= 24*time.Hour:
			out[r.ID] = "expires-1d"
		case left <= 7*24*time.Hour:
			out[r.ID] = "expires-7d"
		}
	}
	return out
}
