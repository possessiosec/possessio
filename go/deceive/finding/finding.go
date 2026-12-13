// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package finding liga a zona de engano à fábrica de patches do guard (BK-V43, BK-V44, BK-G83): converte
// requisições de sessões desviadas em achados no formato neutro possessio-pentest/1 (BK-G82), que o fluxo
// existente de rascunho, compilação, regressão e assinatura humana já consome.
//
// O pacote nunca envia nada pela rede e nunca reproduz requisições: a única reprodução que a suíte faz é a
// avaliação em memória do patch contra a evidência e o corpus de regressão (BK-G93).
package finding

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"

	"possessiosec.com/possessio/go/deceive"
	"possessiosec.com/possessio/go/deceive/schema"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/telemetry"
)

// Request é uma requisição recebida pela zona de engano, na ordem em que chegou.
type Request struct {
	Method, Target string
	Headers        [][2]string
	Body           []byte
}

// Session é uma sessão desviada: ID é o pseudônimo da sessão (nunca o identificador real) e Reason o sinal que
// causou o desvio.
type Session struct {
	ID       string
	Reason   deceive.Outcome
	Requests []Request
}

// Options ajusta o coletor. Zero usa o padrão.
type Options struct {
	// MinSessions: sessões distintas que precisam mostrar a mesma forma para virar achado (padrão 2).
	MinSessions int
	// MaxPerSession: requisições aproveitadas de uma mesma sessão (padrão 20).
	MaxPerSession int
	// MaxBody: maior corpo aceito, em bytes (padrão 64 KiB, o mesmo limite dos achados).
	MaxBody int
}

// Report conta o que entrou e o que foi descartado, para a revisão humana.
type Report struct {
	Sessions, Requests, Shapes, Emitted, BelowThreshold int
	DroppedSecret, DroppedSize, DroppedPerSessionCap    int
}

// Collector agrega sessões e emite achados. Não é seguro para uso concorrente.
type Collector struct {
	o        Options
	sessions map[string]bool
	shapes   map[string]*shape
	rep      Report
}

type shape struct {
	reason   deceive.Outcome
	sessions map[string]bool
	sample   Request
	key      string // serialização canônica da amostra, para escolha determinística
}

// NewCollector cria o coletor.
func NewCollector(o Options) *Collector {
	if o.MinSessions <= 0 {
		o.MinSessions = 2
	}
	if o.MaxPerSession <= 0 {
		o.MaxPerSession = 20
	}
	if o.MaxBody <= 0 {
		o.MaxBody = 64 << 10
	}
	return &Collector{o: o, sessions: map[string]bool{}, shapes: map[string]*shape{}}
}

// highConfidence são os motivos de desvio do BK-V10. Erro comum nunca alimenta a fábrica.
func highConfidence(o deceive.Outcome) bool {
	switch o {
	case deceive.InvalidSignature, deceive.JTIReplay, deceive.CertRevokedWithToken, deceive.CertUnknownWithToken,
		deceive.TokenBoundToOtherDevice, deceive.CanaryUsed, deceive.UnknownRoute:
		return true
	}
	return false
}

// dropHeaders nunca saem: credencial, prova de posse, certificado e asserção de contexto.
var dropHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "dpop": true, "cookie": true, "set-cookie": true,
	"x-forwarded-client-cert": true, "x-client-cert": true, "client-cert": true, "client-cert-chain": true,
	"possessio-context": true, "x-api-key": true, "x-csrf-token": true, "x-xsrf-token": true,
}

// Add registra uma sessão. Uma sessão já vista não conta de novo para o limiar.
func (c *Collector) Add(s Session) error {
	if s.ID == "" {
		return errors.New("finding: session pseudonym is required")
	}
	if !highConfidence(s.Reason) {
		return errors.New("finding: only high-confidence diversions feed the patch factory (BK-V43)")
	}
	if !c.sessions[s.ID] {
		c.sessions[s.ID] = true
		c.rep.Sessions++
	}
	used := 0
	for _, r := range s.Requests {
		c.rep.Requests++
		if len(r.Body) > c.o.MaxBody {
			c.rep.DroppedSize++
			continue
		}
		clean, ok := sanitize(r)
		if !ok {
			c.rep.DroppedSecret++
			continue
		}
		if used >= c.o.MaxPerSession {
			c.rep.DroppedPerSessionCap++
			continue
		}
		used++
		k := shapeOf(clean)
		sh := c.shapes[k]
		if sh == nil {
			sh = &shape{reason: s.Reason, sessions: map[string]bool{}}
			c.shapes[k] = sh
		}
		sh.sessions[s.ID] = true
		if s.Reason < sh.reason {
			sh.reason = s.Reason
		}
		if ser := serialize(clean); sh.key == "" || ser < sh.key {
			sh.sample, sh.key = clean, ser
		}
	}
	return nil
}

func sanitize(r Request) (Request, bool) {
	if telemetry.LooksSecret(r.Target) || telemetry.LooksSecret(string(r.Body)) {
		return Request{}, false
	}
	out := Request{Method: strings.ToUpper(r.Method), Target: r.Target, Body: append([]byte(nil), r.Body...)}
	for _, h := range r.Headers {
		if dropHeaders[strings.ToLower(h[0])] || telemetry.LooksSecret(h[1]) {
			continue
		}
		out.Headers = append(out.Headers, h)
	}
	return out, true
}

// shapeOf: método, caminho sem query, nomes dos parâmetros da query e nomes dos campos de primeiro nível do
// corpo JSON, ordenados. Valores ficam de fora: o mesmo ataque com outro payload é a mesma forma.
func shapeOf(r Request) string {
	path, query, _ := strings.Cut(r.Target, "?")
	var qn []string
	for _, kv := range strings.Split(query, "&") {
		if kv == "" {
			continue
		}
		n, _, _ := strings.Cut(kv, "=")
		qn = append(qn, n)
	}
	sort.Strings(qn)
	body := "opaque"
	if len(bytes.TrimSpace(r.Body)) == 0 {
		body = "empty"
	} else if obj, err := jsonstrict.ParseObject(string(r.Body)); err == nil {
		names := make([]string, 0, len(obj))
		for n := range obj {
			names = append(names, n)
		}
		sort.Strings(names)
		body = "json:" + strings.Join(names, ",")
	}
	return r.Method + " " + path + " ?" + strings.Join(qn, ",") + " " + body
}

func serialize(r Request) string {
	return schema.MustJSON(requestJSON(r).object())
}

type reqJSON struct {
	Method, Target string
	Headers        [][2]string
	Body, BodyHex  string
}

// object monta a saída na ordem fixa dos campos, com o codificador do schema (sem encoding/json em go/deceive).
func (j reqJSON) object() *schema.Object {
	o := schema.NewObject()
	o.Set("method", j.Method)
	o.Set("target", j.Target)
	if len(j.Headers) > 0 {
		hs := make([]any, len(j.Headers))
		for i, h := range j.Headers {
			hs[i] = []any{h[0], h[1]}
		}
		o.Set("headers", hs)
	}
	if j.Body != "" {
		o.Set("body", j.Body)
	}
	if j.BodyHex != "" {
		o.Set("body_hex", j.BodyHex)
	}
	return o
}

func requestJSON(r Request) reqJSON {
	j := reqJSON{Method: r.Method, Target: r.Target, Headers: r.Headers}
	if len(r.Body) > 0 {
		if s := string(r.Body); isStrictObject(s) || isPrintable(s) {
			j.Body = s
		} else {
			j.BodyHex = hex.EncodeToString(r.Body)
		}
	}
	return j
}

// isStrictObject: o corpo do atacante é entrada hostil e só é lido pelo parser estrito (S-0015 §9); JSON
// ambíguo (chave duplicada, dado depois do valor) não conta como JSON.
func isStrictObject(s string) bool {
	_, err := jsonstrict.ParseObject(s)
	return err == nil
}

func isPrintable(s string) bool {
	for _, c := range s {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' || c == 0x7f || c == 0xfffd {
			return false
		}
	}
	return true
}

// Pentest devolve os achados em possessio-pentest/1, ordenados pela forma, e o relatório de contagens.
func (c *Collector) Pentest() ([]byte, Report) {
	rep := c.rep
	rep.Shapes = len(c.shapes)
	keys := make([]string, 0, len(c.shapes))
	for k := range c.shapes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fs := []any{}
	for _, k := range keys {
		sh := c.shapes[k]
		if len(sh.sessions) < c.o.MinSessions {
			rep.BelowThreshold++
			continue
		}
		sum := sha256.Sum256([]byte(k))
		f := schema.NewObject()
		f.Set("reference", "deceive:"+sh.reason.String()+":"+hex.EncodeToString(sum[:6]))
		f.Set("expected", "refuse")
		f.Set("request", requestJSON(sh.sample).object())
		fs = append(fs, f)
	}
	rep.Emitted = len(fs)
	out := schema.NewObject()
	out.Set("format", "possessio-pentest/1")
	out.Set("findings", fs)
	return []byte(schema.MustJSON(out)), rep
}
