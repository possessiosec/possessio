// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package relay é o segundo salto entre a borda e a aplicação legada (spec/suite/relay.md, BK-RY): só repassa o
// pedido que traz um Possessio-Context assinado pelo gate e preso a ele (método, caminho, query, corpo, janela de
// tempo e jti de uso único), e tira a marca antes de repassar. A chave privada fica no gate; o relay tem só a
// pública; a borda não tem nenhuma. Quem toma a borda não forja a marca, e sem a marca a aplicação não responde.
package relay

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"possessiosec.com/possessio/go/pcontext"
)

// Modos (BK-RY20): observe repassa tudo e registra o que recusaria; block recusa.
const (
	Observe = "observe"
	Block   = "block"
)

// DefaultBodyLimit é o corpo que o gate recebe da borda (ext_authz com with_request_body de 64 KiB): acima disso
// o gate não viu o corpo inteiro, não emite bh, e o relay em block recusa (BK-RY12).
const DefaultBodyLimit = 64 << 10

// HeaderName é o cabeçalho da marca.
const HeaderName = "Possessio-Context"

// Config monta o Handler.
type Config struct {
	// Verifier confere a assinatura, iss, aud, vida, htm, htu e jti. AcceptFailedChecks é ignorado: o relay decide
	// checks pelo modo (BK-RY13).
	Verifier *pcontext.Verifier
	// Origin é a origem pública da aplicação (https://app.example.com), a mesma da rota no gate: o htu é ela mais o
	// caminho que chega.
	Origin string
	// Upstream é a aplicação legada (esquema, host e porta).
	Upstream  *url.URL
	Mode      string
	BodyLimit int64
	Transport http.RoundTripper
	Log       *log.Logger
	// Record recebe passagens e recusas em observe (BK-RY21); nil não registra.
	Record *Observation
	Clock  func() time.Time
}

// Handler é o relay.
type Handler struct {
	cfg     Config
	verify  pcontext.Verifier
	proxy   *httputil.ReverseProxy
	passed  atomic.Int64
	refused atomic.Int64
}

// New confere a configuração e devolve o Handler.
func New(cfg Config) (*Handler, error) {
	switch {
	case cfg.Verifier == nil || cfg.Verifier.Keys == nil || cfg.Verifier.Replay == nil:
		return nil, errors.New("relay: sem verificador, chaves ou cache de jti")
	case cfg.Mode != Observe && cfg.Mode != Block:
		return nil, errors.New("relay: modo deve ser observe ou block")
	case cfg.Upstream == nil || (cfg.Upstream.Scheme != "http" && cfg.Upstream.Scheme != "https") || cfg.Upstream.Host == "":
		return nil, errors.New("relay: destino deve ser http[s]://host[:porta]")
	case cfg.Upstream.Path != "" && cfg.Upstream.Path != "/", cfg.Upstream.RawQuery != "", cfg.Upstream.User != nil:
		return nil, errors.New("relay: destino sem caminho, query ou usuário")
	}
	o, err := url.Parse(cfg.Origin)
	if err != nil || o.Scheme != "https" || o.Host == "" || (o.Path != "" && o.Path != "/") || o.RawQuery != "" || o.User != nil {
		return nil, errors.New("relay: origem pública deve ser https://host[:porta]")
	}
	cfg.Origin = "https://" + o.Host
	if cfg.BodyLimit <= 0 {
		cfg.BodyLimit = DefaultBodyLimit
	}
	if cfg.Log == nil {
		cfg.Log = log.Default()
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	h := &Handler{cfg: cfg, verify: *cfg.Verifier}
	h.verify.AcceptFailedChecks = true
	up := cfg.Upstream
	h.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = up.Scheme, up.Host
			// O Host é o que a borda fixou para a aplicação (BK-WAF50); o relay não o troca.
			pr.Out.Host = pr.In.Host
			// Rewrite tira os X-Forwarded-*: os da borda seguem como vieram (o IP do cliente é dela, S-0052).
			for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host"} {
				if v, ok := pr.In.Header[k]; ok {
					pr.Out.Header[k] = v
				}
			}
			stripMark(pr.Out.Header)
		},
		Transport: cfg.Transport,
		ErrorLog:  cfg.Log,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			h.event("upstream-error", "", r, err.Error())
			http.Error(w, "possessio-relay: aplicação indisponível", http.StatusBadGateway)
		},
	}
	return h, nil
}

// Counts devolve quantos pedidos passaram e quantos foram recusados (ou seriam, em observe).
func (h *Handler) Counts() (passed, refused int64) { return h.passed.Load(), h.refused.Load() }

// ServeHTTP confere a marca e repassa, ou recusa.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, complete, err := readBody(r, h.cfg.BodyLimit)
	if err != nil {
		h.event("read-error", "", r, err.Error())
		http.Error(w, "possessio-relay: corpo ilegível", http.StatusBadRequest)
		return
	}
	reason := h.judge(r, body, complete)
	if reason == "" {
		h.passed.Add(1)
		if h.cfg.Record != nil && h.cfg.Mode == Observe {
			h.cfg.Record.Pass(h.cfg.Clock())
		}
	} else {
		h.refused.Add(1)
		if h.cfg.Mode == Block {
			h.event("refused", reason, r, "")
			w.Header().Set("Connection", "close")
			if !complete {
				// BK-UL01: corpo acima do limite da aplicação é 413, o mesmo que a borda, o WAF e o gate respondem.
				http.Error(w, "possessio-relay: corpo acima do limite", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "possessio-relay: pedido sem marca válida do gate", http.StatusForbidden)
			return
		}
		h.event("would-refuse", reason, r, "")
		if h.cfg.Record != nil {
			h.cfg.Record.Refuse(reason, h.cfg.Clock())
		}
	}
	if complete {
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Del("Content-Length")
		r.TransferEncoding = nil
	} else {
		// Só em observe: o que já foi lido segue na frente do resto do corpo.
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
	}
	stripMark(r.Header)
	h.proxy.ServeHTTP(w, r)
}

// judge devolve o motivo da recusa, ou "" se o pedido passa. A ordem é a do verificador (o jti é gasto antes das
// checagens daqui: uma marca com corpo trocado não serve para outra tentativa).
func (h *Handler) judge(r *http.Request, body []byte, complete bool) string {
	claims, err := h.verify.Verify(markValues(r.Header), r.Method, h.cfg.Origin+r.URL.EscapedPath())
	if err == nil && !pcontext.ChecksPassed(claims) {
		return "CHECKS"
	}
	if err == nil {
		err = pcontext.CheckBinding(claims, r.URL.RawQuery, body, complete)
	}
	if err == nil {
		err = pcontext.CheckIdentity(claims, r.Header)
	}
	if err != nil {
		var pe *pcontext.Error
		if errors.As(err, &pe) {
			return pe.Reason
		}
		return "MALFORMED"
	}
	return ""
}

// readBody lê até limit bytes. complete diz se o corpo inteiro coube; quando não coube, body traz o que foi lido
// (limit+1 bytes) e o resto continua em r.Body.
func readBody(r *http.Request, limit int64) (body []byte, complete bool, err error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, true, nil
	}
	if r.ContentLength > limit {
		return nil, false, nil
	}
	body, err = io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, false, err
	}
	return body, int64(len(body)) <= limit, nil
}

// markValues junta a marca sob qualquer grafia que um servidor lê como o mesmo cabeçalho (maiúsculas, "_" no
// lugar de "-"): duas marcas são MULTIPLE, e uma grafia alternativa não escapa da conferência.
func markValues(hd http.Header) []string {
	var out []string
	for k, v := range hd {
		if isMark(k) {
			out = append(out, v...)
		}
	}
	return out
}

// stripMark tira a marca do pedido antes de repassar (BK-RY14): a aplicação não a recebe nem a reaproveita.
func stripMark(hd http.Header) {
	for k := range hd {
		if isMark(k) {
			delete(hd, k)
		}
	}
}

func isMark(k string) bool { return strings.EqualFold(strings.ReplaceAll(k, "_", "-"), HeaderName) }

// event é uma linha JSON por recusa ou erro (BK-RY22): sem query, corpo nem a marca.
func (h *Handler) event(outcome, reason string, r *http.Request, detail string) {
	line, _ := json.Marshal(struct {
		TS      string `json:"ts"`
		Event   string `json:"event"`
		Mode    string `json:"mode"`
		Outcome string `json:"outcome"`
		Reason  string `json:"reason,omitempty"`
		Method  string `json:"method"`
		Path    string `json:"path"`
		RID     string `json:"rid,omitempty"`
		Peer    string `json:"peer"`
		Detail  string `json:"detail,omitempty"`
	}{h.cfg.Clock().UTC().Format(time.RFC3339), "possessio-relay", h.cfg.Mode, outcome, reason, r.Method,
		r.URL.EscapedPath(), r.Header.Get("X-Request-Id"), r.RemoteAddr, detail})
	h.cfg.Log.Print(string(line))
}
