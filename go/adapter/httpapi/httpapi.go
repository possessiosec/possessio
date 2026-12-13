// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package httpapi é o listener HTTP de decisão dos adaptadores (BK-E10), com o contrato de
// go/gate/README.md §3:
//
//   - POST /v1/check: JSON, para callouts (Kong, Sensedia e outros gateways comerciais);
//   - /v1/authz/<caminho>: Envoy ext_authz http_service (o veredito vira status e cabeçalhos);
//   - /v1/auth-request: nginx auth_request (só 2xx, 401 e 403 são entendidos pelo nginx; o status real vai em
//     possessio-status).
//
// Tudo passa pelo core.Adapter: este pacote só lê o formato de cada gateway e escreve o veredito de volta.
package httpapi

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/jsonstrict"
	pserver "possessiosec.com/possessio/go/server"
)

// MaxBody é o maior pedido aceito em /v1/check (o corpo do cliente vai em base64 dentro dele).
const MaxBody = 1 << 20

// Cabeçalhos internos do nginx e do Envoy, que não são do cliente.
const (
	OriginalURI    = "x-original-uri"
	OriginalMethod = "x-original-method"
	OriginalHost   = "x-original-host"
	partialBody    = "x-envoy-auth-partial-body" // o Envoy mandou só parte do corpo (allow_partial_message)
	// Respostas do /v1/auth-request para o nginx (auth_request_set). Nunca vão para o cliente nem para o backend.
	StatusHeader = "possessio-status"
	BodyHeader   = "possessio-body"
	RemoveHeader = "possessio-remove"
)

// Server serve o listener de decisão.
type Server struct {
	Adapter *core.Adapter
	Callers core.Callers
}

// Handler é o mux do listener de decisão.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 404, `{"error":"not_found"}`, nil) })
	mux.HandleFunc("/v1/check", s.check)
	mux.HandleFunc("/v1/authz", s.authz)
	mux.HandleFunc("/v1/authz/", s.authz)
	mux.HandleFunc("/v1/auth-request", s.authRequest)
	return mux
}

func (s *Server) caller(r *http.Request) core.Caller {
	var addr net.Addr
	if ap, err := net.ResolveTCPAddr("tcp", r.RemoteAddr); err == nil {
		addr = ap
	}
	return s.Callers.Resolve(addr, r.TLS)
}

func writeJSON(w http.ResponseWriter, status int, body string, h map[string]string, cookies ...string) {
	for k, v := range h {
		w.Header().Set(k, v)
	}
	for _, c := range cookies {
		w.Header().Add("set-cookie", c)
	}
	// o corpo do gate é JSON, menos o que o re-onboarding responde com o próprio content-type (HTML)
	if _, has := h["content-type"]; body != "" && !has {
		w.Header().Set("content-type", "application/json")
	}
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("x-content-type-options", "nosniff")
	w.WriteHeader(status)
	// Corpo JSON do gate (ou vazio) para o gateway, com content-type application/json e nosniff.
	_, _ = io.WriteString(w, body)
}

// ---------------------------------------------------------------- /v1/check

func optJSON(v string) string {
	if v == "" {
		return "null"
	}
	return pserver.Quote(v)
}

// objectJSON escreve um mapa de strings com as chaves em ordem (saída determinística, sem encoding/json).
func objectJSON(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(pserver.Quote(k) + ":" + pserver.Quote(m[k]))
	}
	b.WriteByte('}')
	return b.String()
}

func arrayJSON(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = pserver.Quote(s)
	}
	return "[" + strings.Join(q, ",") + "]"
}

// ParseCheck lê o JSON do /v1/check. Erro = pedido malformado (400).
func ParseCheck(raw string, caller core.Caller) (core.Request, error) {
	in, err := jsonstrict.ParseObject(raw)
	if err != nil {
		return core.Request{}, err
	}
	bad := jsonstrict.ErrInvalid
	str := func(k string, required bool) (string, error) {
		v, ok := in[k]
		if !ok || v == nil {
			if required {
				return "", bad
			}
			return "", nil
		}
		s, ok := v.(string)
		if !ok {
			return "", bad
		}
		return s, nil
	}
	r := core.Request{Caller: caller, Headers: map[string][]string{}}
	if r.Method, err = str("method", true); err != nil || r.Method == "" {
		return r, bad
	}
	if r.Path, err = str("path", true); err != nil || !strings.HasPrefix(r.Path, "/") {
		return r, bad
	}
	if r.RequestID, err = str("requestId", false); err != nil {
		return r, err
	}
	if r.Authority, err = str("authority", false); err != nil {
		return r, err
	}
	// endereço do cliente como o gateway o viu: sujeito do desafio anti-robô sem prova DPoP (BK-CH14)
	if r.SourceAddress, err = str("sourceAddress", false); err != nil {
		return r, err
	}
	if hs, ok := in["headers"]; ok && hs != nil {
		hm, ok := hs.(map[string]any)
		if !ok {
			return r, bad
		}
		for k, v := range hm {
			l, ok := v.([]any)
			if !ok {
				return r, bad
			}
			for _, x := range l {
				s, ok := x.(string)
				if !ok {
					return r, bad
				}
				r.Headers[k] = append(r.Headers[k], s)
			}
		}
	}
	if b, err := str("body", false); err != nil {
		return r, err
	} else if b != "" {
		if r.Body, err = base64.StdEncoding.DecodeString(b); err != nil {
			return r, bad
		}
		r.BodySeen = true
		if p, ok := in["bodyPartial"]; ok && p == true {
			r.BodySeen = false
		}
	}
	if t, ok := in["tls"]; ok && t != nil {
		tm, ok := t.(map[string]any)
		if !ok {
			return r, bad
		}
		c := &core.ClientCert{}
		for k, dst := range map[string]*string{"clientCertificate": &c.PEM, "clientCertSha256": &c.SHA256} {
			if v, ok := tm[k]; ok && v != nil {
				s, ok := v.(string)
				if !ok {
					return r, bad
				}
				*dst = s
			}
		}
		// "tls" presente declara que o gateway escreve a identidade do certificado: XFCC em headers é do cliente
		r.Cert = c
	}
	return r, nil
}

// CheckJSON é a resposta do /v1/check para o veredito (go/gate/README.md §3).
func CheckJSON(v core.Verdict) string {
	return `{"decision":` + pserver.Quote(v.Kind) + `,"status":` + strconv.Itoa(v.Status) + `,"reason":` + optJSON(v.Reason) +
		`,"mode":` + optJSON(v.Mode) + `,"route":` + optJSON(v.RouteID) +
		`,"upstream":{"set":` + objectJSON(v.UpstreamSet) + `,"remove":` + arrayJSON(v.UpstreamRemove) + `}` +
		`,"response":{"headers":` + objectJSON(v.ResponseHeaders) + `,"body":` + optJSON(v.Body) + cookiesJSON(v.ResponseCookies) + `}}`
}

// cookiesJSON é a lista de Set-Cookie do re-onboarding (S-0018), só quando há algum: os outros vereditos não mudam.
func cookiesJSON(cs []string) string {
	if len(cs) == 0 {
		return ""
	}
	return `,"cookies":` + arrayJSON(cs)
}

func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, `{"error":"method_not_allowed"}`, nil)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil || len(raw) > MaxBody {
		writeJSON(w, 400, `{"error":"invalid_request"}`, nil)
		return
	}
	req, err := ParseCheck(string(raw), s.caller(r))
	if err != nil {
		writeJSON(w, 400, `{"error":"invalid_request"}`, nil)
		return
	}
	writeJSON(w, 200, CheckJSON(s.Adapter.Check(req)), nil)
}

// ---------------------------------------------------------------- cabeçalhos

func headersOf(r *http.Request, internal ...string) map[string][]string {
	skip := map[string]bool{"host": true, "content-length": true, "connection": true}
	for _, h := range internal {
		skip[h] = true
	}
	out := map[string][]string{}
	for k, v := range r.Header {
		lk := strings.ToLower(k)
		if skip[lk] {
			continue
		}
		out[lk] = append(out[lk], v...)
	}
	return out
}

func requestID(h map[string][]string) string {
	if v := h["x-request-id"]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// ---------------------------------------------------------------- /v1/authz (Envoy http_service)

func (s *Server) authz(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/v1/authz")
	path := rest
	if path == "" {
		path = r.Header.Get(OriginalURI)
	} else if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	method := r.Header.Get(OriginalMethod)
	if method == "" {
		method = r.Method
	}
	if !strings.HasPrefix(path, "/") {
		writeJSON(w, 400, `{"error":"invalid_request"}`, nil)
		return
	}
	// corpo do cliente (http_service com with_request_body): o re-onboarding lê o formulário do login
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil || len(raw) > MaxBody {
		writeJSON(w, 413, `{"error":"too_large"}`, nil)
		return
	}
	partial := r.Header.Get(partialBody) == "true"
	h := headersOf(r, OriginalURI, OriginalMethod, partialBody)
	v := s.Adapter.Check(core.Request{RequestID: requestID(h), Method: method, Path: path, Authority: r.Host, Headers: h, Caller: s.caller(r),
		Body: raw, BodySeen: len(raw) > 0 && !partial})
	if v.Forward {
		out := map[string]string{}
		for k, x := range v.UpstreamSet {
			out[k] = x
		}
		// passe do desafio (BK-CH15): o Envoy o devolve ao cliente com allowed_client_headers_on_success
		for k, x := range v.ResponseHeaders {
			out[k] = x
		}
		// o Envoy remove do pedido ao backend os nomes listados aqui (ext_authz http_service)
		out["x-envoy-auth-headers-to-remove"] = strings.Join(v.RemoveAfterSet(), ",")
		writeJSON(w, 200, "", out, v.ResponseCookies...)
		return
	}
	writeJSON(w, v.Status, v.Body, v.ResponseHeaders, v.ResponseCookies...)
}

// ---------------------------------------------------------------- /v1/auth-request (nginx)

// nginxStatus é o status que o nginx entende de um auth_request: 2xx permite, 401 e 403 recusam, o resto vira 500
// no nginx. O status do gate segue em possessio-status e o snippet o devolve tal como veio.
func nginxStatus(status int) int {
	if status == 401 {
		return 401
	}
	return 403
}

func (s *Server) authRequest(w http.ResponseWriter, r *http.Request) {
	path := r.Header.Get(OriginalURI)
	method := r.Header.Get(OriginalMethod)
	if !strings.HasPrefix(path, "/") || method == "" {
		writeJSON(w, 400, `{"error":"invalid_request"}`, nil)
		return
	}
	authority := r.Header.Get(OriginalHost)
	if authority == "" {
		authority = r.Host
	}
	h := headersOf(r, OriginalURI, OriginalMethod, OriginalHost)
	v := s.Adapter.Check(core.Request{RequestID: requestID(h), Method: method, Path: path, Authority: authority, Headers: h, Caller: s.caller(r)})
	// o auth_request do nginx não leva o corpo nem mais de um Set-Cookie: a resposta do re-onboarding não cabe e
	// falha fechada, sem a resposta pela metade (S-0018; use o Envoy nessas rotas)
	if v.Kind == "respond" || len(v.ResponseCookies) > 0 {
		v = core.Unavailable("unavailable.REONBOARD_ADAPTER", v.UpstreamRemove)
	}
	if v.Forward {
		out := map[string]string{}
		for k, x := range v.UpstreamSet {
			out[k] = x
		}
		// passe do desafio (BK-CH15): o snippet do nginx o devolve ao cliente (auth_request_set + add_header)
		for k, x := range v.ResponseHeaders {
			out[k] = x
		}
		out[RemoveHeader] = strings.Join(v.UpstreamRemove, ",")
		out[StatusHeader] = strconv.Itoa(v.Status)
		writeJSON(w, 200, "", out)
		return
	}
	out := map[string]string{}
	for k, x := range v.ResponseHeaders {
		out[k] = x
	}
	out[StatusHeader] = strconv.Itoa(v.Status)
	if v.Body != "" {
		out[BodyHeader] = v.Body
	}
	writeJSON(w, nginxStatus(v.Status), "", out)
}
