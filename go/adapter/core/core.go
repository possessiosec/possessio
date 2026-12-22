// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package core é o núcleo comum dos adaptadores de gateway (S-0001, BK-E3x): traduz o pedido que um gateway viu
// para gate.CheckRequest e o gate.Decision de volta para o que o gateway aplica. Não decide nada. Toda permissão,
// recusa, desafio e modo vêm do Check do gate; o único veredito que o adaptador escreve é a recusa 503 quando o
// gate não respondeu, e esse não carrega modo, porque o adaptador não sabe qual é.
package core

import (
	"encoding/pem"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

// InspectLimit é o tamanho de corpo que a borda entrega para inspeção (with_request_body, max_request_bytes).
// Um corpo que chega com esse tamanho ou mais não conta como visto inteiro, diga a borda o que disser: o Envoy
// às vezes entrega o corpo cortado no limite sem o aviso de corpo parcial (medido no laboratório de legados,
// verificação K4: 4 de 40 pedidos de 100 KiB sem content-length chegaram com 65536 bytes e sem o aviso).
const InspectLimit = 64 << 10

// wholeBody diz se o corpo entregue é o corpo inteiro do pedido: a borda não avisou corte, ele não passa do limite
// de inspeção da aplicação (InspectLimit, ou o limite declarado da rota, BK-UL01), e o content-length do pedido, quando há um, é o tamanho dele. Com exatamente InspectLimit bytes só o
// content-length igual prova que não houve corte (o corte sem aviso da K4 veio sem content-length); 64 KiB é o corpo
// documentado e passa inteiro.
func wholeBody(seen bool, body []byte, headers map[string][]string, limit int) bool {
	if !seen || len(body) == 0 || len(body) > limit {
		return false
	}
	cl := headers["content-length"]
	if len(body) == limit && len(cl) == 0 {
		return false
	}
	if len(cl) > 0 {
		n, err := strconv.ParseInt(strings.TrimSpace(cl[0]), 10, 64)
		if len(cl) != 1 || err != nil || n != int64(len(body)) {
			return false
		}
	}
	return true
}

// XFCC é o cabeçalho de certificado do Envoy (x-forwarded-client-cert): adaptador opcional (S-0062).
const XFCC = "x-forwarded-client-cert"

// ClientCertHeader e ClientCertChainHeader são os cabeçalhos da RFC 9440, a fonte padrão do certificado.
const (
	ClientCertHeader      = server.ClientCertHeader
	ClientCertChainHeader = server.ClientCertChainHeader
)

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

// BodyLimiter é o gate que diz o limite de corpo da rota do pedido (BK-UL01). O gate fora do processo não diz, e
// vale InspectLimit.
type BodyLimiter interface {
	BodyLimit(authority, path, method string) int
}

// BodyLimit é o da rota, como o gate a escolhe.
func (p InProcess) BodyLimit(authority, path, method string) int {
	return p.Gate.BodyLimit(authority, path, method)
}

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

// Adapter é o núcleo, com o gate e a fonte do certificado da borda (edge.certificateSource e
// edge.certificateHeader do gate).
type Adapter struct {
	Gate Checker
	// CertificateSource é a do gate: rfc9440 (padrão), xfcc ou header. Vazio segue a mesma regra da configuração do
	// gate: com CertificateHeader, header; sem, rfc9440.
	CertificateSource string
	CertificateHeader string
}

// limit é o limite de corpo do pedido: o da rota, quando o gate diz, senão InspectLimit.
func (a *Adapter) limit(r Request) int {
	if b, ok := a.Gate.(BodyLimiter); ok {
		return b.BodyLimit(r.Authority, r.Path, r.Method)
	}
	return InspectLimit
}

// source é a fonte efetiva.
func (a *Adapter) source() string {
	switch {
	case a.CertificateSource != "":
		return a.CertificateSource
	case a.CertificateHeader != "":
		return gate.CertSourceHeader
	}
	return gate.CertSourceRFC9440
}

// certNames são os nomes de certificado de todas as fontes; active, os da fonte efetiva.
func (a *Adapter) certNames() (all []string, active map[string]bool) {
	certHeader := strings.ToLower(a.CertificateHeader)
	all = []string{ClientCertHeader, ClientCertChainHeader, XFCC}
	if certHeader != "" {
		all = append(all, certHeader)
	}
	active = map[string]bool{}
	switch a.source() {
	case gate.CertSourceXFCC:
		active[XFCC] = true
	case gate.CertSourceHeader:
		if certHeader != "" {
			active[certHeader] = true
		}
	case gate.CertSourceRFC9440:
		active[ClientCertHeader], active[ClientCertChainHeader] = true, true
	}
	return all, active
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
	certNames, active := a.certNames()
	isCert := map[string]bool{}
	for _, h := range certNames {
		isCert[h] = true
	}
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
		case isCert[h]:
			// só a fonte configurada, e só da borda que não declarou o certificado à parte (BK-E11, BK-OS03)
			if !keepCert || !active[h] {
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
	if !keepCert {
		// sem borda não há identidade de certificado, venha de onde vier (BK-E11); com o certificado declarado à
		// parte, o único é o que o adaptador monta abaixo
		for _, h := range certNames {
			drop(h)
		}
	}
	if r.Caller.Edge && r.Cert != nil {
		for name, value := range r.Cert.declared(a.source(), strings.ToLower(a.CertificateHeader)) {
			headers[name] = []string{value}
		}
	}
	rid := r.RequestID
	if rid == "" {
		rid = gate.NewRequestID()
	}
	body := r.Body
	return &gate.CheckRequest{RequestID: rid, Method: r.Method, RawPath: r.Path, Authority: r.Authority, SourceAddress: r.SourceAddress, Headers: headers,
		EdgeCaller: r.Caller.Edge, Caller: r.Caller.ID, Body: body, BodySeen: wholeBody(r.BodySeen, body, headers, a.limit(r))}, stripped
}

// declared monta o certificado declarado na forma da fonte do gate: Client-Cert (RFC 9440, padrão), XFCC (adaptador
// opcional) ou o cabeçalho próprio. Sem o PEM, só o XFCC carrega o hash; nas outras fontes nada é escrito e o gate
// trata o pedido como sem certificado (falha fechada para token preso a certificado).
func (c *ClientCert) declared(source, certHeader string) map[string]string {
	out := map[string]string{}
	switch source {
	case gate.CertSourceXFCC:
		if x := c.xfcc(); x != "" {
			out[XFCC] = x
		}
	case gate.CertSourceHeader:
		if p := c.pemText(); p != "" && certHeader != "" {
			out[certHeader] = url.QueryEscape(p)
		}
	default:
		if p := c.pemText(); p != "" {
			if b, _ := pem.Decode([]byte(p)); b != nil && b.Type == "CERTIFICATE" {
				out[ClientCertHeader] = server.FormatClientCert(b.Bytes)
			} else {
				// PEM ilegível: um valor que o gate recusa (cert.MALFORMED), nunca a falta de certificado
				out[ClientCertHeader] = ":!:"
			}
		}
	}
	return out
}

// pemText é o PEM declarado, já sem o url-encoding ($ssl_client_escaped_cert).
func (c *ClientCert) pemText() string {
	pemText := c.PEM
	if pemText != "" && !strings.Contains(pemText, "\n") { // sem quebra de linha: veio url-encoded
		if d, err := url.QueryUnescape(pemText); err == nil {
			pemText = d
		}
	}
	return pemText
}

// xfcc monta o elemento único do XFCC a partir do certificado declarado. Os valores são escapados: um campo
// injetado (";By=…") vira texto dentro do valor, e quem recusa é o gate (cert.MALFORMED).
func (c *ClientCert) xfcc() string {
	var parts []string
	if c.SHA256 != "" {
		parts = append(parts, "Hash="+url.QueryEscape(strings.ToLower(strings.TrimSpace(c.SHA256))))
	}
	if p := c.pemText(); p != "" {
		parts = append(parts, `Cert="`+url.QueryEscape(p)+`"`)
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
