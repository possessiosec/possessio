// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"sort"
	"time"
)

// Config devolve a configuração em uso. Imutável: ApplyPolicy troca o ponteiro inteiro.
func (g *Gate) Config() *Config { return g.cfg.Load() }

// ApplyPolicy troca as rotas pelas de um bundle do sync do plano de controle (control-plane-sync §7), de forma
// atômica e sem reiniciar: cada requisição vê a configuração antiga ou a nova inteira, nunca uma mistura. As rotas
// passam pelas mesmas regras da carga do arquivo (ParseConfig) e pelos módulos registrados; qualquer recusa
// mantém a configuração atual. tag entra no hash da configuração (o log de decisão mostra qual bundle valia).
// Emissor, token, chamadores e borda continuam os do arquivo local.
func (g *Gate) ApplyPolicy(routes []any, tag string, now time.Time) error {
	cur := g.cfg.Load()
	modules := map[string]bool{}
	for k := range g.mods {
		modules[k] = true
	}
	r := &reader{}
	ids := map[string]bool{}
	var list []*Route
	for _, o := range routes {
		m, ok := o.(map[string]any)
		if !ok {
			return cerr("MALFORMED", "rota inválida")
		}
		rt, err := route(r, m, cur.DefaultOrigin, now, modules)
		if err != nil {
			return err
		}
		if ids[rt.ID] || rt.ID == "default" {
			return cerr("ROUTE_DUPLICATE", "rota repetida: "+rt.ID)
		}
		ids[rt.ID] = true
		// S-0063: o bundle não tira um caminho do perfil de conformidade nem o relaxa
		if err := cur.Conformance.checkRoute(rt); err != nil {
			return err
		}
		for _, other := range list {
			if other.collides(rt) {
				return cerr("ROUTE_AMBIGUOUS", "rotas "+other.ID+" e "+rt.ID+" casam os mesmos caminhos")
			}
		}
		list = append(list, rt)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].specificity() > list[j].specificity() })
	next := *cur
	next.Routes = list
	// as origens da escolha por host vêm das rotas que valem agora: com as do arquivo, o host de um app novo no bundle
	// cairia na escolha só por caminho e levaria a rota de outro app (RouteForHost)
	next.origins = map[string]bool{}
	for _, r := range list {
		next.origins[r.Origin] = true
	}
	next.Hash = cur.fileHash() + "+" + tag
	if err := checkModules(&next, g.mods); err != nil {
		return err
	}
	g.cfg.Store(&next)
	return nil
}

// SetPolicyStale liga ou desliga a recusa fechada das rotas em enforce por política vencida (BK-R13).
func (g *Gate) SetPolicyStale(stale bool) { g.stale.Store(stale) }

// PolicyStale diz se a política está vencida.
func (g *Gate) PolicyStale() bool { return g.stale.Load() }

// fileHash é o hash do arquivo local, sem a marca de um bundle aplicado antes.
func (c *Config) fileHash() string {
	if c.fileHashValue != "" {
		return c.fileHashValue
	}
	return c.Hash
}

// DefaultJwksFetch é a busca do JWKS do IdP que o gate usa sem Options.JwksFetch: token.jwks embutido ou GET em
// token.jwksUri. O sync usa como reserva quando o bundle não traz JWKS.
func DefaultJwksFetch(cfg *Config) func() (string, error) {
	if cfg.JwksInline != "" {
		inline := cfg.JwksInline
		return func() (string, error) { return inline, nil }
	}
	return httpJwks(cfg.JwksURI)
}
