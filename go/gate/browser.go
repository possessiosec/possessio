// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"log"
	"strings"

	"possessiosec.com/possessio/go/challenge"
)

// BrowserFlow atende as rotas "require": "reonboard" (S-0018, spec/suite/reonboard.md §12): o navegador de uma
// aplicação legada sem MFA, que não traz DPoP nem token. O fluxo decide a rota inteira: encaminha ao backend
// (Forward, com Set e Remove só para cabeçalhos que não são de identidade) ou responde no lugar dele (páginas e
// APIs do onboarding, login e logout legados, que ele mesmo leva à aplicação). O aparelho nativo prova DPoP e
// cadastro no núcleo antes e chega aqui com device true.
//
// Ordem na rota: núcleo (só para o aparelho nativo), extensões (guard, deceive) sobre a passagem provisória,
// desafio anti-robô e, por último, o fluxo; nada que recusa antes chega ao re-onboarding, que tem efeitos (envia
// código, vai à aplicação). Erro do fluxo é 503 unavailable.REONBOARD, nunca permissão.
type BrowserFlow interface {
	Requirement() string // "reonboard"
	Handle(ctx *Context, device bool) (Decision, error)
	// Report recebe o motivo de um desafio anti-robô recusado nesta rota; quem implementa decide o que vira sinal.
	Report(ctx *Context, reason string)
}

// browserFlow roda extensões, desafio e o fluxo sobre a passagem provisória p (com a asserção do gate).
func (g *Gate) browserFlow(e *eval, p Decision, device bool) Decision {
	if !p.Forward {
		g.observe(e, p)
		return p
	}
	out := g.extensions(e, p)
	if !out.Forward {
		g.observe(e, out)
		return out
	}
	if e.route.BrowserSig {
		if d, done := g.browserSig(e, out); done {
			g.observe(e, d)
			return d
		} else {
			out = d
		}
	}
	var pass map[string]string
	var risk *challenge.Risk
	if g.ch != nil && !e.sigExempt {
		c, challenged := g.challenge(e, out)
		if challenged {
			if c.Reason != "challenge.REQUIRED" {
				g.browser.Report(g.context(e), c.Reason)
			}
			g.observe(e, c)
			return c
		}
		pass, risk = c.ResponseHeaders, c.Risk
	}
	ctx := g.context(e)
	ctx.Upstream = map[string]string{}
	for k, v := range out.Set {
		ctx.Upstream[k] = v
	}
	f, err := g.browser.Handle(ctx, device)
	if err != nil {
		log.Printf("re-onboarding falhou, recusando com 503: %v", err)
		d := g.unavailable(e, "unavailable.REONBOARD")
		g.observe(e, d)
		return d
	}
	var d Decision
	if f.Forward {
		d = out
		set := map[string]string{} // sem dica de tamanho: nenhuma soma de tamanhos para transbordar (CodeQL)
		for k, v := range out.Set {
			set[k] = v
		}
		for k, v := range f.Set {
			if k = strings.ToLower(k); !identityName(k) {
				set[k] = v
			}
		}
		d.Set = set
		d.Remove = mergeNames(out.Remove, f.Remove)
		d.ResponseHeaders = mergeHeaders(out.ResponseHeaders, f.ResponseHeaders)
	} else {
		mode, route := e.where()
		d = Decision{Kind: f.Kind, Status: f.Status, Reason: f.Reason, Mode: mode, RouteID: route, Remove: e.remove,
			ResponseHeaders: mergeHeaders(nil, f.ResponseHeaders), Body: f.Body, RateKey: out.RateKey}
		if d.Kind == "" || d.Kind == "allow" || d.Kind == "monitor-allow" {
			d.Kind = "respond"
		}
		if d.Status < 100 || d.Status > 599 {
			d.Status = 500
		}
	}
	d.ResponseCookies = append(append([]string(nil), out.ResponseCookies...), f.ResponseCookies...)
	d.ResponseHeaders = mergeHeaders(d.ResponseHeaders, pass)
	d.Risk = risk
	g.observe(e, d)
	return d
}

// identityName: cabeçalho que só o gate escreve para o backend (a asserção e os simples do BK-X14).
func identityName(h string) bool {
	for _, i := range IdentityHeaders {
		if h == i {
			return true
		}
	}
	return strings.HasPrefix(h, "x-possessio-")
}

func mergeNames(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range [][]string{a, b} {
		for _, h := range l {
			if h = strings.ToLower(h); !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	return out
}

func mergeHeaders(a, b map[string]string) map[string]string {
	if len(a) == 0 && len(b) == 0 {
		return a
	}
	out := map[string]string{} // sem dica de tamanho: nenhuma soma de tamanhos para transbordar (CodeQL)
	for k, v := range a {
		out[strings.ToLower(k)] = v
	}
	for k, v := range b {
		out[strings.ToLower(k)] = v
	}
	return out
}
