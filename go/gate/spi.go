// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"fmt"
	"log"
)

// Context é o que um módulo ou extensão vê depois das etapas do núcleo (proof, token, certificado, aparelho). Sem
// token, proof nem corpo de certificado: só identificadores e as claims verificadas.
type Context struct {
	Request  *CheckRequest // cabeçalhos do cliente, já sem os de identidade vindos de fora
	RouteID  string
	Mode     string
	HTU      string
	Subject  *string
	JKT      *string
	X5tS256  *string
	DeviceID *string
	Claims   map[string]any // claims do token verificado (nil se não verificou)
	AMR      []string       // amr acumulado dos módulos
	Failure  string         // recusa já encontrada por uma etapa anterior (em monitor as etapas continuam)
	Path     string         // caminho normalizado, sem a query
	// Upstream são os cabeçalhos que o gate escreveria para o backend nesta passagem (a asserção
	// possessio-context). Só para o BrowserFlow, que os leva quando ele mesmo vai à aplicação (login, logout).
	Upstream map[string]string
	// Finding is where an extension writes what it found, for the decision log; never nil inside the gate.
	Finding *Finding
}

// Finding is what an extension saw in the request against a contract (BK-G96): the action (would_deny, deny or
// failed), the type of the violation and the declared field. Never the value sent (BK-G14).
type Finding struct{ Action, Type, Field string }

// ModuleResult é o resultado de um ProofModule. Recusa é 401 ou 403; 401 com Challenge pede nova prova.
type ModuleResult struct {
	OK              bool
	Reason          string // dbsc.<MOTIVO>, stepup.<MOTIVO>
	Status          int
	Challenge       bool
	ResponseHeaders map[string]string
	AMR             []string // acrescentados ao amr da asserção quando conferiu (ex.: passkey)
}

// Passed é a prova conferida.
func Passed(amr ...string) ModuleResult { return ModuleResult{OK: true, Status: 200, AMR: amr} }

// Denied é a recusa sem desafio.
func Denied(reason string, status int) ModuleResult {
	return ModuleResult{Reason: reason, Status: status}
}

// ChallengeResult é a recusa 401 que pede nova prova, com os cabeçalhos do desafio.
func ChallengeResult(reason string, headers map[string]string) ModuleResult {
	return ModuleResult{Reason: reason, Status: 401, Challenge: true, ResponseHeaders: headers}
}

// ProofModule é a prova extra exigida por uma rota, plugada na etapa "step-up ou sessão DBSC" do BK-E21:
// possessio-passkey (step-up, BK-W*) e possessio-dbsc (sessão, BK-D*). O gate recusa subir quando uma rota exige
// um requisito sem módulo. Um módulo decide só a sua prova: não lê modo, não grava jti, não escreve cabeçalho para
// o backend. Dependência fora do ar: devolva um erro que satisfaça errors.Is(err, ErrUnavailable).
type ProofModule interface {
	Requirement() string // dbsc ou step-up
	// Bound é o anti-downgrade (BK-X3): true se a requisição pertence a algo que o módulo já vinculou (sessão DBSC
	// registrada), mesmo sem a prova. Aí nenhum modo deixa passar sem a prova.
	Bound(ctx *Context) (bool, error)
	Evaluate(ctx *Context) (ModuleResult, error)
}

// ProofInputValidator é opcional: valida a forma da credencial antes da escolha da prova e do modo.
// Não consulta dependências nem executa efeitos. Entrada inválida recusa em todos os modos.
type ProofInputValidator interface {
	ValidateInput(headers map[string][]string) ModuleResult
}

// DecisionExtension revê o veredito depois do núcleo: possessio-guard (contratos e patches que só restringem,
// BK-G*) e possessio-deceive (BK-V*). O gate garante "só restringe": sobre uma recusa, um retorno que repassaria é
// descartado e contado. Pânico ou erro aqui vira 503, nunca permissão. nil mantém o veredito.
type DecisionExtension interface {
	Name() string
	Review(ctx *Context, proposed Decision) (*Decision, error)
}

func (g *Gate) context(e *eval) *Context {
	c := &Context{Request: e.req, Mode: e.mode, HTU: e.htu, Subject: e.sub(), X5tS256: e.x5t, Claims: e.claims,
		AMR: append([]string(nil), e.amr...), Failure: e.failure, Path: e.path, Finding: &e.finding}
	if e.route != nil {
		c.RouteID = e.route.ID
	}
	if e.proof != nil {
		j := e.proof.JKT
		c.JKT = &j
	}
	if e.device != nil {
		d := e.device.DeviceID
		c.DeviceID = &d
	}
	return c
}

// requiredModules são os requisitos de rota que pedem módulo.
func requiredModules(cfg *Config) map[string]bool {
	need := map[string]bool{}
	for _, r := range cfg.Routes {
		if r.Require == "dbsc" || r.Require == "dbsc-or-dpop" {
			need["dbsc"] = true
		}
		if len(r.StepUp) > 0 {
			need["step-up"] = true
		}
		if r.Require == "reonboard" {
			need["reonboard"] = true
		}
		if r.BrowserSig {
			need["browser-sig"] = true
		}
	}
	return need
}

func checkModules(cfg *Config, mods map[string]ProofModule) error {
	for m := range requiredModules(cfg) {
		if m != "reonboard" && m != "browser-sig" && mods[m] == nil {
			return fmt.Errorf("rota exige o módulo %s, que não foi registrado", m)
		}
	}
	return nil
}

// extensions aplica as extensões na ordem; a regra "só restringe" é do gate.
func (g *Gate) extensions(e *eval, d Decision) (out Decision) {
	current := d
	for _, x := range g.exts {
		r, err := g.review(x, e, current)
		if err != nil {
			log.Printf("extensão %s falhou, recusando com 503: %v", x.Name(), err)
			return g.unavailable(e, "unavailable.INTERNAL")
		}
		if r == nil {
			continue
		}
		if !current.Forward {
			if r.Forward {
				g.loosened.Add(1) // tentou transformar recusa em permissão: descartado
			}
			continue
		}
		if r.Forward {
			// repassando, a extensão não troca a asserção nem deixa de remover os cabeçalhos de identidade
			set := map[string]string{}
			for k, v := range r.Set {
				set[k] = v
			}
			set["possessio-context"] = current.Set["possessio-context"]
			reason := r.Reason
			if reason == "" {
				reason = current.Reason
			}
			current = Decision{Forward: true, Kind: r.Kind, Status: 200, Reason: reason, Mode: current.Mode, RouteID: current.RouteID,
				Set: set, Remove: union(current.Remove, r.Remove)}
		} else {
			current = Decision{Kind: r.Kind, Status: r.Status, Reason: r.Reason, Mode: current.Mode, RouteID: current.RouteID,
				Remove: union(current.Remove, r.Remove), ResponseHeaders: r.ResponseHeaders, Body: r.Body}
		}
	}
	return current
}

func (g *Gate) review(x DecisionExtension, e *eval, d Decision) (r *Decision, err error) {
	defer func() {
		if p := recover(); p != nil {
			r, err = nil, fmt.Errorf("extensão %s falhou: %v", x.Name(), p)
		}
	}()
	return x.Review(g.context(e), d)
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range [][]string{a, b} {
		for _, s := range l {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// DiscardedLoosening conta as vezes que uma extensão tentou transformar recusa em permissão.
func (g *Gate) DiscardedLoosening() int64 { return g.loosened.Load() }
