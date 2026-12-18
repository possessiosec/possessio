// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package internalapi é o listener interno do gate, separado do de decisão e do de saúde:
//
//	GET  /v1/jwks            chave pública da asserção Possessio-Context (BK-X12)
//	POST /v1/device-binding  vínculo do aparelho para o IdP no /token (BK-I24, BK-I43)
//	POST /v1/ssf/push        SETs do provedor de identidade, entrega push do RFC 8935 (S-0063, BK-RV02)
//
// O chamador de /v1/device-binding é autenticado por mTLS (cadeia verificada e SAN mapeado) ou por corpo assinado
// com Possessio-Signature: t=<unix>,kid=<id>,v1=<b64url HMAC-SHA256(chave, t + "." + corpo)>, com t a até 60 s
// do relógio do gate e as chaves em deviceBindingKeys. O endpoint nunca muda o estado do aparelho (S-0006): só
// lê o cadastro e acrescenta uma observação.
package internalapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// MaxBody é o maior corpo aceito em /v1/device-binding.
const MaxBody = 64 * 1024

// MaxSignatureSkew é a maior distância entre o t da assinatura e o relógio do gate.
const MaxSignatureSkew = 60 * time.Second

// Backend é o que o listener lê do gate em execução; *gate.Gate cumpre. A configuração é lida a cada pedido, então
// as chaves de deviceBindingKeys acompanham a recarga do arquivo.
type Backend interface {
	Config() *gate.Config
	Registry() gate.Registry
	Observe(gate.Observation)
	AssertionJWKS() string
}

// Server serve o listener interno.
type Server struct {
	Gate    Backend
	Callers core.Callers
	Clock   func() time.Time
	SSF     http.Handler // receptor SSF em push; nil = rota ausente. O SET assinado autentica o transmissor.
}

// Handler é o mux do listener interno.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { write(w, 404, `{"error":"not_found"}`, nil) })
	mux.HandleFunc("/v1/jwks", s.jwks)
	mux.HandleFunc("/v1/device-binding", s.deviceBinding)
	if s.SSF != nil {
		mux.Handle("/v1/ssf/push", s.SSF)
	}
	return mux
}

func write(w http.ResponseWriter, status int, body string, h map[string]string) {
	for k, v := range h {
		w.Header().Set(k, v)
	}
	if w.Header().Get("cache-control") == "" {
		w.Header().Set("cache-control", "no-store")
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("x-content-type-options", "nosniff")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body) // resposta curta ao chamador interno; falha de escrita é conexão caída
}

// safe transforma pânico no handler em 503 sem detalhe, nunca 500 com detalhe interno (BK-X22).
func safe(w http.ResponseWriter) {
	if r := recover(); r != nil {
		log.Printf("listener interno: falha no handler, recusando com 503: %v", r)
		write(w, 503, `{"error":"temporarily_unavailable","reason":"unavailable.INTERNAL"}`, nil)
	}
}

func (s *Server) jwks(w http.ResponseWriter, r *http.Request) {
	defer safe(w)
	if r.Method != http.MethodGet {
		write(w, 405, `{"error":"method_not_allowed"}`, nil)
		return
	}
	write(w, 200, s.Gate.AssertionJWKS(), map[string]string{"cache-control": "max-age=60"})
}

func (s *Server) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

// mtls diz se o pedido veio por TLS com um chamador identificado pela cadeia verificada.
func (s *Server) mtls(r *http.Request) bool {
	if r.TLS == nil {
		return false
	}
	var addr net.Addr
	if ap, err := net.ResolveTCPAddr("tcp", r.RemoteAddr); err == nil {
		addr = ap
	}
	return s.Callers.Resolve(addr, r.TLS).ID != ""
}

func (s *Server) deviceBinding(w http.ResponseWriter, r *http.Request) {
	defer safe(w)
	if r.Method != http.MethodPost {
		write(w, 405, `{"error":"method_not_allowed"}`, nil)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil || len(raw) > MaxBody {
		write(w, 400, `{"error":"invalid_request"}`, nil)
		return
	}
	now := s.now()
	if !s.mtls(r) && !SignatureOK(r.Header.Get("possessio-signature"), raw, s.Gate.Config().DeviceBindingKeys, now) {
		write(w, 401, `{"error":"unauthorized"}`, nil)
		return
	}
	in, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		write(w, 400, `{"error":"invalid_request"}`, nil)
		return
	}
	sub, ok1 := in["sub"].(string)
	jkt, ok2 := in["jkt"].(string)
	_, ok3 := in["client_id"].(string)
	var x5t *string
	if v, has := in["x5t#S256"]; has && v != nil {
		str, ok := v.(string)
		if !ok {
			ok1 = false
		}
		x5t = &str
	}
	if !ok1 || !ok2 || !ok3 {
		write(w, 400, `{"error":"invalid_request"}`, nil)
		return
	}
	reg := s.Gate.Registry()
	dev, err := reg.FindByJKT(jkt)
	if err != nil {
		write(w, 503, `{"error":"temporarily_unavailable","reason":"unavailable.REGISTRY"}`, nil)
		return
	}
	status, deviceID := classify(dev, sub, x5t)
	outcome := "device-binding:" + status
	route := "idp:/token"
	o := gate.Observation{At: now, Sub: &sub, JKT: &jkt, X5t: x5t, RouteID: &route, Outcome: &outcome}
	if deviceID != "" {
		o.DeviceID = &deviceID
	}
	s.Gate.Observe(o)
	body := `{"status":` + server.Quote(status)
	if deviceID != "" {
		body += `,"device_id":` + server.Quote(deviceID)
	}
	write(w, 200, body+"}", nil)
}

// classify é o veredito do vínculo. Aparelho de outro usuário é "mismatch" sem device_id (não revela o aparelho
// alheio); certificado apresentado que não é o do aparelho também é "mismatch".
func classify(d *server.DeviceRecord, sub string, x5t *string) (status, deviceID string) {
	switch {
	case d == nil:
		return "unregistered", ""
	case !equal(d.Subject, sub):
		return "mismatch", ""
	case !d.Active:
		return "revoked", d.DeviceID
	case x5t != nil && (d.CertificateX5t == nil || !equal(*d.CertificateX5t, *x5t)):
		return "mismatch", d.DeviceID
	}
	return "registered", d.DeviceID
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// SignatureOK confere Possessio-Signature (BK-I43): t=<unix>,kid=<id>,v1=<b64url HMAC-SHA256(chave, t + "." +
// corpo)>, com t a até 60 s de now, kid conhecido e partes sem repetição.
func SignatureOK(header string, body []byte, keys map[string][]byte, now time.Time) bool {
	if header == "" {
		return false
	}
	parts := map[string]string{}
	for _, p := range strings.Split(header, ",") {
		i := strings.IndexByte(p, '=')
		if i <= 0 {
			return false
		}
		k := strings.TrimSpace(p[:i])
		if _, dup := parts[k]; dup {
			return false
		}
		parts[k] = strings.TrimSpace(p[i+1:])
	}
	key, ok := keys[parts["kid"]]
	if !ok || parts["kid"] == "" || parts["t"] == "" || parts["v1"] == "" {
		return false
	}
	t, err := strconv.ParseInt(parts["t"], 10, 64)
	if err != nil {
		return false
	}
	if d := now.Unix() - t; d > int64(MaxSignatureSkew/time.Second) || d < -int64(MaxSignatureSkew/time.Second) {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(parts["t"] + "."))
	mac.Write(body)
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return equal(want, parts["v1"])
}
