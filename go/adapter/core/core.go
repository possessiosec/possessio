// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package core é o núcleo comum dos adaptadores de gateway (S-0001, BK-E3x): traduz o pedido que um gateway viu
// para gate.CheckRequest e o gate.Decision de volta para o que o gateway aplica. Não decide nada. Toda permissão,
// recusa, desafio e modo vêm do Check do gate; o único veredito que o adaptador escreve é a recusa 503 quando o
// gate não respondeu, e esse não carrega modo, porque o adaptador não sabe qual é.
package core

import (
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/gate"
)

// InspectLimit é o tamanho de corpo que a borda entrega para inspeção (with_request_body, max_request_bytes).
// Um corpo que chega com esse tamanho ou mais não conta como visto inteiro, diga a borda o que disser: o Envoy
// às vezes entrega o corpo cortado no limite sem o aviso de corpo parcial (medido no laboratório de legados,
// verificação K4: 4 de 40 pedidos de 100 KiB sem content-length chegaram com 65536 bytes e sem o aviso).
const InspectLimit = 64 << 10

// wholeBody diz se o corpo entregue é o corpo inteiro do pedido: a borda não avisou corte, ele é menor que o limite
// de inspeção, e o content-length do pedido, quando há um, é o tamanho dele.
func wholeBody(seen bool, body []byte, headers map[string][]string) bool {
	if !seen || len(body) == 0 || len(body) >= InspectLimit {
		return false
	}
	if cl := headers["content-length"]; len(cl) > 0 {
		n, err := strconv.ParseInt(strings.TrimSpace(cl[0]), 10, 64)
		if len(cl) != 1 || err != nil || n != int64(len(body)) {
			return false
		}
	}
	return true
}

// XFCC é o cabeçalho de certificado do Envoy (x-forwarded-client-cert).
const XFCC = "x-forwarded-client-cert"

// Caller é quem chamou o adaptador, autenticado pelo transporte (mTLS ou loopback declarado), nunca por cabeçalho
// (BK-X20). Só Edge pode trazer identidade de certificado (BK-E11).
type Caller struct {
	ID   string
	Edge bool
}

// ClientCert é a identidade do certificado que o próprio gateway extraiu do TLS do cliente, nos estilos de
// callout (Sensedia, Kong): PEM da folha (cru ou url-encoded) e/ou SHA-256 do DER em hexadecimal.
type ClientCert struct {
	PEM    string
	SHA256 string
}

// Request é o pedido como o gateway o viu.
type Request struct {
	RequestID, Method, Path, Authority string
	// SourceAddress é o endereço do cliente como o gateway o viu (Envoy: source.address do CheckRequest). Sujeito do
	// desafio anti-robô quando não há prova DPoP (BK-CH14); vazio quando o gateway não informa.
	SourceAddress string
	// Headers são os cabeçalhos do cliente, com qualquer caixa. O núcleo não altera o mapa.
	Headers map[string][]string
	Caller  Caller
	Body    []byte
	// BodySeen false: o gateway não mandou o corpo inteiro (o guard aplica só cabeçalhos, caminho e tamanho).
	BodySeen bool
	// Cert não nulo: o gateway declarou o certificado à parte. Então todo XFCC ou cabeçalho de certificado dentro
	// de Headers é do cliente e é descartado, mesmo de um chamador de borda.
	Cert *ClientCert
}

// Checker é o gate. Um erro quer dizer que o gate não respondeu (transporte, tempo esgotado).
type Checker interface {
	Check(*gate.CheckRequest) (gate.Decision, error)
}

// InProcess é o gate no mesmo processo; nunca devolve erro (o gate já converte falha interna em 503).
type InProcess struct{ Gate *gate.Gate }

// Check delega ao gate.
func (p InProcess) Check(r *gate.CheckRequest) (gate.Decision, error) { return p.Gate.Check(r), nil }

// Verdict é o que o gateway aplica, já sem margem para interpretação: repassar com UpstreamSet e UpstreamRemove,
// ou responder Status com ResponseHeaders e Body.
type Verdict struct {
	Forward     bool
	Kind        string // allow, monitor-allow, deny, challenge, respond
	Status      int
	Reason      string
	Mode        string // modo devolvido pelo gate; vazio quando o gate não respondeu
	RouteID     string
	UpstreamSet map[string]string
	// UpstreamRemove é removido antes de UpstreamSet ser escrito; por isso inclui os nomes que o gate escreve por
	// cima (possessio-context). Gateway que aplica a remoção depois da escrita usa RemoveAfterSet.
	UpstreamRemove  []string
	ResponseHeaders map[string]string
	Body            string
	// Risk é a pontuação do pedido (S-0033), só para o log do gateway (metadados do ext_authz no Envoy); nunca
	// muda o veredito. Nil quando o desafio não rodou ou o gate não respondeu.
	Risk *challenge.Risk
	// ResponseCookies são os Set-Cookie ao cliente, um por item, na passagem e na resposta (re-onboarding, S-0018).
	ResponseCookies []string
	// RateKey é a chave do aparelho validado para o balde por aparelho do Envoy depois do gate (S-0029); vazia
	// quando nada foi validado. Só vai ao gateway como metadado, nunca ao backend.
	RateKey string
}

// Adapter é o núcleo, com o gate e o cabeçalho de certificado da borda (edge.certificateHeader do gate).
type Adapter struct {
	Gate              Checker
	CertificateHeader string
}

// Check traduz, pergunta ao gate e traduz de volta. Nunca entra em pânico para fora.
func (a *Adapter) Check(r Request) (v Verdict) {
	var stripped []string
	defer func() {
		if p := recover(); p != nil {
			log.Printf("adaptador: falha interna, recusando com 503: %v", p)
			v = Unavailable("unavailable.INTERNAL", stripped)
		}
	}()
	cr, stripped := a.Translate(r)
	if a.Gate == nil {
		return Unavailable("unavailable.GATE", stripped)
	}
	d, err := a.Gate.Check(cr)
	if err != nil {
		log.Printf("adaptador: gate não respondeu, recusando com 503: %v", err)
		return Unavailable("unavailable.GATE", stripped)
	}
	return Apply(d, stripped)
}

// identity diz se o cabeçalho (minúsculo) é de identidade: nunca vem de fora (BK-X13). Os cabeçalhos do desafio
// anti-robô (possessio-pow, possessio-pass, possessio-challenge-response) e os de sinal da pontuação de risco
// (possessio-tls-fingerprint, possessio-behavior, S-0033) vão ao gate, que os consome e sempre os remove antes do
// backend (BK-CH10, BK-RS10); o fingerprint TLS só segue quando o chamador é a borda (Translate).
func identity(h string) bool {
	for _, c := range challenge.Headers {
		if h == c {
			return false
		}
	}
	for _, c := range challenge.SignalHeaders {
		if h == c {
			return false
		}
	}
	for _, i := range gate.IdentityHeaders {
		if h == i {
			return true
		}
	}
	return strings.HasPrefix(h, "possessio-") || strings.HasPrefix(h, "x-possessio-")
}

// Translate monta o pedido do gate e devolve os nomes de cabeçalho descartados, que também saem na remoção para o
// backend.
func (a *Adapter) Translate(r Request) (*gate.CheckRequest, []string) {
	certHeader := strings.ToLower(a.CertificateHeader)
	keepCert := r.Caller.Edge && r.Cert == nil
	headers := make(map[string][]string, len(r.Headers))
	seen := map[string]bool{}
	var stripped []string
	drop := func(h string) {
		if !seen[h] {
			seen[h] = true
			stripped = append(stripped, h)
		}
	}
	for _, h := range gate.IdentityHeaders {
		drop(h)
	}
	for k, vs := range r.Headers {
		h := strings.ToLower(k)
		switch {
		case identity(h):
			drop(h)
			continue
		case h == XFCC || (certHeader != "" && h == certHeader):
			if !keepCert {
				drop(h)
				continue
			}
		case h == challenge.HeaderTLSFingerprint && !r.Caller.Edge:
			// o fingerprint TLS é escrito pela borda (Envoy de referência, S-0033); de outro chamador é do cliente
			drop(h)
			continue
		}
		headers[h] = append(headers[h], vs...)
	}
	if !r.Caller.Edge {
		// sem borda não há identidade de certificado, venha de onde vier (BK-E11)
		drop(XFCC)
		if certHeader != "" {
			drop(certHeader)
		}
	}
	if r.Caller.Edge && r.Cert != nil {
		drop(XFCC)
		if certHeader != "" {
			drop(certHeader)
		}
		if x := r.Cert.xfcc(); x != "" {
			headers[XFCC] = []string{x}
		}
	}
	rid := r.RequestID
	if rid == "" {
		rid = gate.NewRequestID()
	}
	body := r.Body
	return &gate.CheckRequest{RequestID: rid, Method: r.Method, RawPath: r.Path, Authority: r.Authority, SourceAddress: r.SourceAddress, Headers: headers,
		EdgeCaller: r.Caller.Edge, Caller: r.Caller.ID, Body: body, BodySeen: wholeBody(r.BodySeen, body, headers)}, stripped
}

// xfcc monta o elemento único do XFCC a partir do certificado declarado. Os valores são escapados: um campo
// injetado (";By=…") vira texto dentro do valor, e quem recusa é o gate (cert.MALFORMED).
func (c *ClientCert) xfcc() string {
	var parts []string
	if c.SHA256 != "" {
		parts = append(parts, "Hash="+url.QueryEscape(strings.ToLower(strings.TrimSpace(c.SHA256))))
	}
	if c.PEM != "" {
		pem := c.PEM
		if !strings.Contains(pem, "\n") { // sem quebra de linha: veio url-encoded ($ssl_client_escaped_cert)
			if d, err := url.QueryUnescape(pem); err == nil {
				pem = d
			}
		}
		parts = append(parts, `Cert="`+url.QueryEscape(pem)+`"`)
	}
	return strings.Join(parts, ";")
}

// RemoveAfterSet é UpstreamRemove sem os nomes de UpstreamSet: para gateways que removem depois de escrever (Envoy
// ext_authz aplica headers_to_remove depois de headers).
func (v Verdict) RemoveAfterSet() []string {
	var out []string
	for _, h := range v.UpstreamRemove {
		if _, set := v.UpstreamSet[h]; !set {
			out = append(out, h)
		}
	}
	return out
}

// Apply leva o veredito do gate para o gateway sem mudar nada dele: só junta à remoção os cabeçalhos que o
// adaptador descartou.
func Apply(d gate.Decision, stripped []string) Verdict {
	v := Verdict{Forward: d.Forward, Kind: d.Kind, Status: d.Status, Reason: d.Reason, Mode: d.Mode, RouteID: d.RouteID,
		Body: d.Body, ResponseHeaders: map[string]string{}, UpstreamSet: map[string]string{}, Risk: d.Risk, RateKey: d.RateKey,
		ResponseCookies: append([]string(nil), d.ResponseCookies...)}
	for k, x := range d.ResponseHeaders {
		v.ResponseHeaders[k] = x
	}
	if d.Forward {
		for k, x := range d.Set {
			v.UpstreamSet[strings.ToLower(k)] = x
		}
	}
	seen := map[string]bool{}
	for _, l := range [][]string{d.Remove, stripped} {
		for _, h := range l {
			h = strings.ToLower(h)
			if seen[h] {
				continue
			}
			seen[h] = true
			v.UpstreamRemove = append(v.UpstreamRemove, h)
		}
	}
	return v
}

// Unavailable é a recusa 503 quando o gate não respondeu: sem modo e sem rota, que só o gate conhece.
func Unavailable(reason string, stripped []string) Verdict {
	v := Apply(gate.Decision{Kind: "deny", Status: 503, Reason: reason,
		ResponseHeaders: map[string]string{"retry-after": "5"},
		Body:            fmt.Sprintf(`{"error":"temporarily_unavailable","reason":%q}`, reason)}, stripped)
	if len(v.UpstreamRemove) == 0 {
		v.UpstreamRemove = append([]string(nil), gate.IdentityHeaders...)
	}
	return v
}
