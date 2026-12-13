// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"log"
)

// BrowserSignature é a assinatura transparente do navegador (S-0046, spec/suite/browser-sign.md): um Service
// Worker instalado pelo próprio gate assina cada pedido do navegador com uma chave WebCrypto não exportável
// (RFC 9421, com Content-Digest da RFC 9530), e o gate confere antes de encaminhar. Atende as rotas
// "require": "browser-sig" e as rotas de navegador (reonboard, dbsc, dbsc-or-dpop) com "browserSig": true.
//
// O módulo decide só a assinatura e o que ele mesmo serve (página de partida, scripts, registro da chave); o modo
// da rota é do gate. Dependência fora do ar: erro que satisfaça errors.Is(err, ErrUnavailable).
type BrowserSignature interface {
	Handle(ctx *Context) (SignatureResult, error)
}

// Ações do SignatureResult.
const (
	SigPass    = iota // assinatura conferida: segue para o desafio e o backend
	SigFail           // assinatura ausente ou inválida: o modo da rota decide, salvo Bound
	SigRespond        // o módulo responde no lugar do backend (scripts, partida, registro), em qualquer modo
)

// SignatureResult é o veredito do módulo.
type SignatureResult struct {
	Action int
	Reason string // bsig.<MOTIVO>
	// Bound é o anti-downgrade (BK-BS31): o cookie de sessão do pedido já está vinculado a uma chave; sem a
	// assinatura dela, nenhum modo deixa passar.
	Bound           bool
	Status          int
	ResponseHeaders map[string]string
	ResponseCookies []string
	Body            string
	KeyID           string // chave conferida, para a cota por aparelho depois do gate
	// ChallengeExempt: o pedido passou por um bilhete que só sai em pedido assinado que já passou pelo desafio
	// anti-robô (upgrade de WebSocket, que não leva cabeçalho do desafio); o gate não desafia de novo (BK-BS52).
	ChallengeExempt bool
}

// browserSig roda a assinatura sobre a decisão provisória p (já com a asserção). Devolve a decisão final do
// módulo e true quando ele encerra o pedido (resposta própria ou recusa); senão a decisão p acrescida do que ele
// manda ao cliente (bilhete do WebSocket) e false.
func (g *Gate) browserSig(e *eval, p Decision) (Decision, bool) {
	if g.bsig == nil || !p.Forward {
		return p, false
	}
	r, err := g.bsig.Handle(g.context(e))
	if err != nil {
		log.Printf("assinatura do navegador indisponível, recusando com 503: %v", err)
		return g.unavailable(e, "unavailable.BSIG"), true
	}
	mode, route := e.where()
	switch r.Action {
	case SigRespond:
		st := r.Status
		if st < 100 || st > 599 {
			st = 500
		}
		return Decision{Kind: "respond", Status: st, Reason: r.Reason, Mode: mode, RouteID: route, Remove: p.Remove,
			ResponseHeaders: mergeHeaders(nil, r.ResponseHeaders), ResponseCookies: append([]string(nil), r.ResponseCookies...),
			Body: r.Body, RateKey: p.RateKey}, true
	case SigFail:
		if r.Bound || mode == "enforce" {
			st := r.Status
			if st != 401 && st != 403 {
				st = 401
			}
			h := mergeHeaders(map[string]string{"possessio-bs-error": r.Reason}, r.ResponseHeaders)
			return Decision{Kind: "deny", Status: st, Reason: r.Reason, Mode: mode, RouteID: route, Remove: p.Remove,
				ResponseHeaders: h, ResponseCookies: append([]string(nil), r.ResponseCookies...),
				Body: `{"error":"invalid_signature","reason":` + quoteReason(r.Reason) + `}`}, true
		}
		// monitor e off: passa marcado, com o motivo no log de decisão
		if p.Kind == "allow" {
			p.Kind = "monitor-allow"
		}
		if p.Reason == "" {
			p.Reason = r.Reason
		}
		return p, false
	}
	e.sigExempt = r.ChallengeExempt
	p.ResponseCookies = append(append([]string(nil), p.ResponseCookies...), r.ResponseCookies...)
	p.ResponseHeaders = mergeHeaders(p.ResponseHeaders, r.ResponseHeaders)
	if p.RateKey == "" && r.KeyID != "" {
		p.RateKey = "bsig:" + r.KeyID
	}
	return p, false
}

func quoteReason(s string) string {
	out := []byte{'"'}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\\' || c < 0x20 || c > 0x7e {
			continue
		}
		out = append(out, c)
	}
	return string(append(out, '"'))
}

// BrowserSigPrefix é o prefixo dos caminhos que o módulo serve (scripts, partida, registro da chave).
const BrowserSigPrefix = "/.possessio/bs/"

// signedBrowser atende a rota "require": "browser-sig" do navegador sem DPoP: extensões (guard, deceive) sobre a
// passagem provisória p, a assinatura e, por último, o desafio anti-robô, que o Service Worker resolve sozinho.
func (g *Gate) signedBrowser(e *eval, p Decision) Decision {
	out := g.extensions(e, p)
	if !out.Forward {
		g.observe(e, out)
		return out
	}
	out, done := g.browserSig(e, out)
	if done {
		g.observe(e, out)
		return out
	}
	if g.ch != nil && !e.sigExempt {
		c, challenged := g.challenge(e, out)
		if challenged {
			g.observe(e, c)
			return c
		}
		out = c
	}
	g.observe(e, out)
	return out
}
