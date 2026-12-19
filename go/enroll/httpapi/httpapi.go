// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package httpapi é a camada HTTP do possessio-enroll (spec/suite/enroll.md §2). Ela confere o access token e a
// prova DPoP de cada chamada com os validadores de go/server e entrega à matrícula um chamador já verificado.
// Não decide nada da matrícula: cada recusa do serviço vira um status e um motivo, e falha de dependência é 503.
//
// Listener público (Public):
//
//	POST /v1/enroll/challenge     desafio de uso único ligado ao jkt de quem pede
//	POST /v1/enroll               matrícula: desafio, CSR, atestação (ou formato da atestação posterior)
//	POST /v1/enroll/attestation   atestação da chave mTLS já instalada (certificado no mTLS)
//	POST /v1/enroll/renew         renovação (certificado no mTLS, CSR de chave nova)
//	POST /v1/enroll/rebind        chave DPoP nova no mesmo aparelho (certificado no mTLS)
//	POST /v1/devices/{id}/revoke  o usuário revoga um aparelho dele (exige o passo a mais)
//
// Listener do operador (Operator), nunca exposto junto do público:
//
//	POST /v1/operator/devices/{id}/suspend | resume | revoke
package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"possessiosec.com/possessio/go/enroll"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// MaxBody é o maior corpo aceito. Um CSR P-256 tem cerca de 300 bytes; a evidência de atestação, alguns kB.
const MaxBody = 64 * 1024

// Config é o que a camada HTTP precisa saber do entorno.
type Config struct {
	// PublicOrigin é a origem pública do serviço (https://enroll.example.com). O htu da prova DPoP é conferido
	// contra ela, nunca contra o Host do pedido.
	PublicOrigin string
	// Scopes são os escopos que autorizam a matrícula; o token precisa trazer ao menos um.
	Scopes []string
	// StepUpClaim e StepUpValues dizem como o IdP marca o passo a mais (BK-A15): a claim do token verificado e os
	// valores aceitos. Sem valores, nenhuma chamada conta como passo a mais.
	StepUpClaim  string
	StepUpValues []string
	// StepUpMaxAge limita a idade da autenticação que conta como passo a mais: a claim auth_time do token tem de
	// estar dentro deste prazo. Zero não confere a idade. Um token antigo de uma sessão com segundo fator não é um
	// segundo fator apresentado agora.
	StepUpMaxAge time.Duration
}

// Server liga a matrícula ao HTTP.
type Server struct {
	Service  *enroll.EnrollmentService
	Registry enroll.DeviceRegistry // só leitura aqui: dono do aparelho na revogação pelo usuário
	Tokens   *server.TokenVerifier
	Proofs   *server.Validator
	Config   Config
	Clock    func() time.Time
	// Log recebe uma linha por pedido atendido; nil usa log.Printf. Nunca recebe token, prova, CSR ou certificado.
	Log func(line string)
}

var deviceIDPath = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// Public é o mux do listener público.
func (s *Server) Public() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", notFound)
	mux.HandleFunc("/v1/enroll/challenge", s.public(s.challenge))
	mux.HandleFunc("/v1/enroll", s.public(s.enroll))
	mux.HandleFunc("/v1/enroll/attestation", s.public(s.attestation))
	mux.HandleFunc("/v1/enroll/renew", s.public(s.renew))
	mux.HandleFunc("/v1/enroll/rebind", s.public(s.rebind))
	mux.HandleFunc("/v1/devices/", s.public(s.userRevoke))
	return mux
}

// Operator é o mux do listener do operador. Quem chama já foi autenticado pelo listener (loopback ou mTLS);
// o nome do operador vem do corpo e só entra na auditoria.
func (s *Server) Operator() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", notFound)
	mux.HandleFunc("/v1/operator/devices/", s.operator)
	return mux
}

func notFound(w http.ResponseWriter, _ *http.Request) { write(w, 404, "not_found", "") }

func write(w http.ResponseWriter, status int, errCode, reason string) {
	body := map[string]any{"error": errCode}
	if reason != "" {
		body["reason"] = reason
	}
	writeJSON(w, status, body)
}

// writeJSON responde com o JSON de v, codificado pelo encoding/json (que escapa <, > e &), como
// application/json e com nosniff.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("content-type", "application/json")
	w.Header().Set("x-content-type-options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // resposta curta; falha de escrita é conexão caída
}

func (s *Server) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

// logf grava uma linha de log. Os campos já vão por strconv.Quote, e mesmo assim quebra de linha e controle são
// neutralizados aqui, no ponto único de saída: nenhum valor vindo do pedido (o caminho, o id) forja outra linha
// (CodeQL go/log-injection).
func (s *Server) logf(line string) {
	line = strings.ReplaceAll(line, "\n", `\n`)
	line = strings.ReplaceAll(line, "\r", `\r`)
	line = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, line)
	if s.Log != nil {
		s.Log(line)
		return
	}
	log.Print(line)
}

// call é um pedido público já autenticado.
type call struct {
	caller enroll.Caller
	body   map[string]any
	x5t    string // certificado do aparelho verificado pelo TLS deste listener; vazio sem certificado
}

// public autentica e entrega o pedido ao handler. Pânico vira 503 sem detalhe.
func (s *Server) public(h func(w http.ResponseWriter, r *http.Request, c call)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p := recover(); p != nil {
				s.logf("possessio-enroll: falha no handler, recusando com 503")
				write(w, 503, "temporarily_unavailable", "unavailable.INTERNAL")
			}
		}()
		c, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		h(w, r, c)
	}
}

// readBody lê um corpo JSON estrito e pequeno. Corpo vazio vale objeto vazio.
func readBody(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("allow", "POST")
		write(w, 405, "method_not_allowed", "")
		return nil, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody+1))
	if err != nil || len(raw) > MaxBody {
		write(w, 413, "invalid_request", "request.BODY_TOO_LARGE")
		return nil, false
	}
	if len(raw) == 0 {
		return map[string]any{}, true
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("content-type")); err != nil || mt != "application/json" {
		write(w, 415, "invalid_request", "request.CONTENT_TYPE")
		return nil, false
	}
	body, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		write(w, 400, "invalid_request", "request.MALFORMED")
		return nil, false
	}
	return body, true
}

// authenticate confere o access token, a prova DPoP e o escopo (BK-A11, BK-I21).
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (call, bool) {
	body, ok := readBody(w, r)
	if !ok {
		return call{}, false
	}
	deny := func(reason, challenge string) (call, bool) {
		w.Header().Set("www-authenticate", challenge)
		write(w, 401, "invalid_token", reason)
		return call{}, false
	}
	// algs: os algoritmos que o validador da matrícula aceita (S-0064).
	algs := server.AlgsHeader(s.Proofs.Algs())
	wwwAccess := `DPoP error="invalid_token", algs="` + algs + `"`
	wwwProof := `DPoP error="invalid_dpop_proof", algs="` + algs + `"`
	hs := r.Header.Values("Authorization")
	if len(hs) != 1 {
		return deny("token.MISSING", wwwAccess)
	}
	a, err := server.ParseAuthorization(hs[0])
	if err != nil || (!strings.EqualFold(a.Scheme, "DPoP") && !strings.EqualFold(a.Scheme, "Bearer")) {
		return deny("token.MALFORMED", wwwAccess)
	}
	claims, err := s.Tokens.Verify(a.Token)
	if err != nil {
		var te *server.TokenError
		if errors.As(err, &te) && te.Reason == "JWKS_UNAVAILABLE" {
			write(w, 503, "temporarily_unavailable", "unavailable.JWKS")
			return call{}, false
		}
		if !s.Tokens.Keys.Available() {
			write(w, 503, "temporarily_unavailable", "unavailable.JWKS")
			return call{}, false
		}
		return deny("token.INVALID", wwwAccess)
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return deny("token.NO_SUBJECT", wwwAccess)
	}
	// a prova é obrigatória mesmo com token ao portador: é ela que diz qual chave está sendo cadastrada
	proofs := r.Header.Values("DPoP")
	if len(proofs) == 0 {
		return deny("proof.MISSING", wwwProof)
	}
	proof, err := s.Proofs.Validate(server.DPoPRequest{DPoP: proofs, Method: r.Method, HTU: s.Config.PublicOrigin + r.URL.EscapedPath(),
		AccessToken: &a.Token})
	if err != nil {
		var pe *server.ProofError
		if errors.As(err, &pe) {
			return deny("proof."+string(pe.Reason), wwwProof)
		}
		write(w, 503, "temporarily_unavailable", "unavailable.REPLAY_CACHE")
		return call{}, false
	}
	// token com cnf só vale com a prova da chave confirmada (BK-S1)
	cnf, _ := claims["cnf"].(map[string]any)
	if _, has := claims["cnf"]; has && cnf == nil {
		return deny("binding.MALFORMED", wwwAccess)
	}
	var x5t *string
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		v := server.X5tS256(r.TLS.VerifiedChains[0][0].Raw)
		x5t = &v
	}
	// token vinculado a um certificado (x5t#S256) só vale na conexão que apresenta esse certificado
	if _, err := server.CheckTokenBinding(cnf, &a.Scheme, &proof.JKT, x5t); err != nil {
		var be *server.BindingError
		reason := "binding.INVALID"
		if errors.As(err, &be) {
			reason = "binding." + be.Reason
		}
		return deny(reason, wwwAccess)
	}
	if !hasScope(claims["scope"], s.Config.Scopes) {
		w.Header().Set("www-authenticate", `DPoP error="insufficient_scope", algs="`+server.AlgsHeader(s.Proofs.Algs())+`"`)
		write(w, 403, "insufficient_scope", "token.SCOPE")
		return call{}, false
	}
	c := call{body: body, caller: enroll.Caller{Subject: sub, JKT: proof.JKT, StepUp: s.steppedUp(claims), RequestID: requestID(r, proof.JTI)}}
	if x5t != nil {
		c.x5t = *x5t
	}
	return c, true
}

func hasScope(claim any, want []string) bool {
	s, _ := claim.(string)
	for _, have := range strings.Fields(s) {
		for _, w := range want {
			if have == w {
				return true
			}
		}
	}
	return false
}

func (s *Server) steppedUp(claims map[string]any) bool {
	if s.Config.StepUpClaim == "" {
		return false
	}
	v, _ := claims[s.Config.StepUpClaim].(string)
	if v == "" {
		return false
	}
	for _, ok := range s.Config.StepUpValues {
		if v == ok {
			return s.fresh(claims)
		}
	}
	return false
}

// fresh confere a idade da autenticação (auth_time) contra StepUpMaxAge. Sem auth_time, com prazo configurado, não conta.
func (s *Server) fresh(claims map[string]any) bool {
	if s.Config.StepUpMaxAge <= 0 {
		return true
	}
	var at int64
	switch v := claims["auth_time"].(type) {
	case float64:
		at = int64(v)
	case int64:
		at = v
	default:
		return false
	}
	age := s.now().Sub(time.Unix(at, 0))
	return age >= -time.Minute && age <= s.Config.StepUpMaxAge
}

// requestID é o id da auditoria: derivado do jti da prova, que é único por pedido aceito. Nunca um valor
// livre do cliente.
func requestID(_ *http.Request, jti string) string {
	h := sha256.Sum256([]byte(jti))
	return base64.RawURLEncoding.EncodeToString(h[:12])
}

func str(m map[string]any, k string) string { v, _ := m[k].(string); return v }

// b64 aceita base64 padrão ou url, com ou sem preenchimento.
func b64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if strings.ContainsAny(s, "+/") {
		return base64.RawStdEncoding.DecodeString(s)
	}
	return base64.RawURLEncoding.DecodeString(s)
}

var statusOf = map[enroll.Reason]int{
	enroll.ChallengeUnknown: 400, enroll.ChallengeExpired: 400, enroll.ChallengeKeyMismatch: 400, enroll.BadCSR: 400,
	enroll.AttestationRequired: 403, enroll.AttestationInvalid: 403, enroll.StepUpRequired: 403,
	enroll.KeyReused: 409, enroll.JKTAlreadyBound: 409, enroll.CertificateRequired: 401,
	enroll.DeviceUnknown: 404, enroll.DeviceNotActive: 409, enroll.UserMismatch: 403, enroll.KeyNotRegistered: 403,
	enroll.CAExpiresTooSoon: 503, enroll.IssuanceFailed: 503,
	enroll.AttestationNotPending: 409, enroll.AttestationExpired: 403,
}

// fail traduz o erro da matrícula. O que não é recusa tipada é dependência fora: 503, nunca sucesso.
func (s *Server) fail(w http.ResponseWriter, op string, c enroll.Caller, err error) {
	var ee *enroll.EnrollmentError
	if errors.As(err, &ee) {
		status, ok := statusOf[ee.Reason]
		if !ok {
			status = 503
		}
		code := "enrollment_refused"
		if status == 503 {
			code = "temporarily_unavailable"
			w.Header().Set("retry-after", "5")
		}
		s.logf(`{"event":"enroll","op":` + strconv.Quote(op) + `,"outcome":"refused","reason":` + strconv.Quote(string(ee.Reason)) +
			`,"rid":` + strconv.Quote(c.RequestID) + `}`)
		write(w, status, code, string(ee.Reason))
		return
	}
	s.logf(`{"event":"enroll","op":` + strconv.Quote(op) + `,"outcome":"unavailable","rid":` + strconv.Quote(c.RequestID) + `}`)
	w.Header().Set("retry-after", "5")
	write(w, 503, "temporarily_unavailable", "unavailable.REGISTRY")
}

func (s *Server) ok(op string, c enroll.Caller, deviceID string) {
	s.logf(`{"event":"enroll","op":` + strconv.Quote(op) + `,"outcome":"ok","device_id":` + strconv.Quote(deviceID) +
		`,"rid":` + strconv.Quote(c.RequestID) + `}`)
}

func (s *Server) challenge(w http.ResponseWriter, _ *http.Request, c call) {
	ch, err := s.Service.NewChallenge(c.caller)
	if err != nil {
		s.fail(w, "challenge", c.caller, err)
		return
	}
	s.ok("challenge", c.caller, "")
	writeJSON(w, 200, map[string]any{"challenge": ch.Value, "expires_at": ch.ExpiresAt.Unix()})
}

func result(r *enroll.EnrollmentResult) map[string]any {
	enc := base64.StdEncoding.EncodeToString
	chain := make([]string, 0, len(r.Certificate.Chain))
	for _, c := range r.Certificate.Chain {
		chain = append(chain, enc(c))
	}
	out := map[string]any{"device_id": r.DeviceID, "certificate": enc(r.Certificate.DER), "chain": chain, "renew_after": r.RenewAfter.Unix(),
		"attestation_level": string(r.AttestationLevel)}
	if !r.AttestationDueAt.IsZero() {
		out["attestation_due_at"] = r.AttestationDueAt.Unix()
	}
	return out
}

func (s *Server) enroll(w http.ResponseWriter, _ *http.Request, c call) {
	csr, err := b64(str(c.body, "csr"))
	if err != nil || len(csr) == 0 || str(c.body, "challenge") == "" {
		write(w, 400, "invalid_request", "request.MALFORMED")
		return
	}
	var out *enroll.EnrollmentResult
	att, hasAtt := c.body["attestation"].(map[string]any)
	switch {
	case c.body["attestation"] != nil && !hasAtt:
		write(w, 400, "invalid_request", "request.MALFORMED")
		return
	case hasAtt && str(c.body, "deferred_format") != "":
		write(w, 400, "invalid_request", "request.MALFORMED")
		return
	case hasAtt:
		data, derr := b64(str(att, "data"))
		if derr != nil || str(att, "format") == "" {
			write(w, 400, "invalid_request", "request.MALFORMED")
			return
		}
		out, err = s.Service.Enroll(c.caller, str(c.body, "challenge"), csr, &enroll.AttestationEvidence{Format: str(att, "format"), Data: data})
	case str(c.body, "deferred_format") != "":
		out, err = s.Service.EnrollPendingAttestation(c.caller, str(c.body, "challenge"), csr, str(c.body, "deferred_format"))
	default:
		out, err = s.Service.Enroll(c.caller, str(c.body, "challenge"), csr, nil)
	}
	if err != nil {
		s.fail(w, "enroll", c.caller, err)
		return
	}
	s.ok("enroll", c.caller, out.DeviceID)
	writeJSON(w, 201, result(out))
}

func (s *Server) attestation(w http.ResponseWriter, _ *http.Request, c call) {
	list, _ := c.body["evidence"].([]any)
	var ev [][]byte
	for _, x := range list {
		t, _ := x.(string)
		b, err := b64(t)
		if err != nil || len(b) == 0 {
			write(w, 400, "invalid_request", "request.MALFORMED")
			return
		}
		ev = append(ev, b)
	}
	if len(ev) == 0 || len(ev) > 8 || str(c.body, "format") == "" || str(c.body, "challenge") == "" {
		write(w, 400, "invalid_request", "request.MALFORMED")
		return
	}
	d, err := s.Service.CompleteAttestation(c.caller, c.x5t, str(c.body, "challenge"),
		enroll.InstalledKeyEvidence{Format: str(c.body, "format"), Evidence: ev, KeyID: str(c.body, "key_id")})
	if err != nil {
		s.fail(w, "attestation", c.caller, err)
		return
	}
	s.ok("attestation", c.caller, d.DeviceID)
	writeJSON(w, 200, map[string]any{"device_id": d.DeviceID, "state": string(d.State), "attestation_level": string(d.AttestationLevel)})
}

func (s *Server) renew(w http.ResponseWriter, _ *http.Request, c call) {
	csr, err := b64(str(c.body, "csr"))
	if err != nil || len(csr) == 0 {
		write(w, 400, "invalid_request", "request.MALFORMED")
		return
	}
	out, err := s.Service.Renew(c.caller, c.x5t, csr)
	if err != nil {
		s.fail(w, "renew", c.caller, err)
		return
	}
	s.ok("renew", c.caller, out.DeviceID)
	writeJSON(w, 200, result(out))
}

func (s *Server) rebind(w http.ResponseWriter, _ *http.Request, c call) {
	d, err := s.Service.Rebind(c.caller, c.x5t)
	if err != nil {
		s.fail(w, "rebind", c.caller, err)
		return
	}
	s.ok("rebind", c.caller, d.DeviceID)
	writeJSON(w, 200, map[string]any{"device_id": d.DeviceID})
}

// devicePath separa /prefixo/{id}/{ação}; id fora do formato é 404.
func devicePath(path, prefix string) (id, action string, ok bool) {
	rest, found := strings.CutPrefix(path, prefix)
	if !found {
		return "", "", false
	}
	id, action, found = strings.Cut(rest, "/")
	if !found || !deviceIDPath.MatchString(id) || strings.Contains(action, "/") {
		return "", "", false
	}
	return id, action, true
}

// userRevoke: o usuário revoga um aparelho dele. Exige o passo a mais: com um token roubado, revogar o aparelho
// do dono seria negar o serviço a ele.
func (s *Server) userRevoke(w http.ResponseWriter, r *http.Request, c call) {
	id, action, ok := devicePath(r.URL.Path, "/v1/devices/")
	if !ok || action != "revoke" {
		notFound(w, r)
		return
	}
	if !c.caller.StepUp {
		s.fail(w, "revoke", c.caller, &enroll.EnrollmentError{Reason: enroll.StepUpRequired})
		return
	}
	d, err := s.Registry.ByID(id)
	if err != nil {
		s.fail(w, "revoke", c.caller, err)
		return
	}
	// aparelho de outro usuário responde como aparelho inexistente: não confirma ids alheios
	if d == nil || d.Subject != c.caller.Subject {
		s.fail(w, "revoke", c.caller, &enroll.EnrollmentError{Reason: enroll.DeviceUnknown})
		return
	}
	if err := s.Service.Revoke(c.caller.Subject, id, c.caller.RequestID); err != nil {
		s.fail(w, "revoke", c.caller, err)
		return
	}
	s.ok("revoke", c.caller, id)
	writeJSON(w, 200, map[string]any{"device_id": id, "state": "revoked"})
}

var operatorName = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

func (s *Server) operator(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if p := recover(); p != nil {
			write(w, 503, "temporarily_unavailable", "unavailable.INTERNAL")
		}
	}()
	id, action, ok := devicePath(r.URL.Path, "/v1/operator/devices/")
	if !ok {
		notFound(w, r)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	actor, rid := str(body, "actor"), str(body, "request_id")
	if !operatorName.MatchString(actor) || !operatorName.MatchString(rid) {
		write(w, 400, "invalid_request", "request.MALFORMED")
		return
	}
	c := enroll.Caller{Subject: "operator:" + actor, RequestID: rid}
	var err error
	switch action {
	case "suspend":
		err = s.Service.Suspend(c.Subject, id, rid)
	case "resume":
		err = s.Service.Resume(c.Subject, id, rid)
	case "revoke":
		err = s.Service.Revoke(c.Subject, id, rid)
	default:
		notFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, "operator-"+action, c, err)
		return
	}
	s.ok("operator-"+action, c, id)
	writeJSON(w, 200, map[string]any{"device_id": id, "action": action})
}
