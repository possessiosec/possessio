// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package bsig é a assinatura transparente do navegador para aplicações web legadas (S-0046,
// spec/suite/browser-sign.md): o gate serve uma página de partida que registra um Service Worker; o SW cria uma
// chave ECDSA P-256 não exportável no WebCrypto, guarda no IndexedDB e assina cada pedido com RFC 9421
// (método, URL de destino, Content-Digest da RFC 9530, created, nonce, keyid). O Service confere a assinatura,
// vincula o cookie de sessão da aplicação (e, se configurado, o token de um cabeçalho como o Authorization) à chave
// e recusa a mesma credencial vinda de outro navegador ou sem assinatura. Nenhuma ação do usuário.
package bsig

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

//go:embed assets/sw.js
var swJS string

//go:embed assets/boot.js
var bootJS string

//go:embed assets/boot.html
var bootHTML string

// TicketCookie é o cookie do bilhete do WebSocket (BK-BS50): o SW não vê o pedido de upgrade, então cada pedido
// assinado renova um bilhete curto, HttpOnly, amarrado à chave.
const TicketCookie = "__Host-possessio-bs-ws"

// marcador do script original de um Service Worker da aplicação, importado pelo invólucro (BK-BS40)
const originalMarker = "possessio-bs=orig"

// Config da assinatura do navegador.
type Config struct {
	Clock  server.Clock
	Store  Store              // nil = MemoryStore
	Replay server.ReplayCache // o mesmo cache de jti do gate (Redis em produção)
	// SessionCookies são os cookies de sessão da aplicação que ficam vinculados à chave (BK-BS30).
	SessionCookies []string
	// SessionHeaders são cabeçalhos que levam a credencial de sessão da aplicação, como o Authorization de uma
	// aplicação de página única (BK-BS34). Nomes em minúsculas. O valor vale sem o esquema ("Bearer x" e "x" são a
	// mesma credencial), e com cabeçalhos configurados o valor de um cookie de sessão também vale como a mesma
	// credencial em qualquer um deles (BK-BS36, BK-BS37).
	SessionHeaders []string
	// SessionCookiePath é o Path com que a aplicação grava os cookies de sessão; padrão "/". Serve para apagá-los
	// no navegador que perdeu a chave (BK-BS33).
	SessionCookiePath string
	Skew              time.Duration // janela do created; padrão 90 s
	LinkTTL           time.Duration // vínculo cookie→chave, renovado a cada uso; padrão 12 h
	KeyTTL            time.Duration // chave sem uso vence; padrão 30 dias
	// TicketKey liga o bilhete do WebSocket (≥ 32 bytes, igual em todas as réplicas). nil = upgrade sem bilhete
	// é recusado como pedido sem assinatura.
	TicketKey []byte
	TicketTTL time.Duration // padrão 120 s
	// AppWorkers são os caminhos dos Service Workers da própria aplicação (BK-BS40). Fora desta lista, um SW da
	// aplicação não consegue se registrar no lugar do nosso (o script dele chega sem assinatura e é recusado).
	AppWorkers []string
	// CrossOrigins são outras origens protegidas pelo mesmo gate que o SW também assina (BK-BS45).
	CrossOrigins []string
	// Secure grava os cookies com Secure (padrão true; false só em laboratório http://localhost).
	Insecure bool
}

// Service é o gate.BrowserSignature.
type Service struct {
	c     Config
	store Store
	sw    string
}

// ErrConfig recusa a montagem.
var ErrConfig = errors.New("bsig: configuração inválida")

// New valida e monta.
func New(c Config) (*Service, error) {
	if c.Clock == nil || c.Replay == nil {
		return nil, fmt.Errorf("%w: relógio e cache de replay são obrigatórios", ErrConfig)
	}
	if c.TicketKey != nil && len(c.TicketKey) < 32 {
		return nil, fmt.Errorf("%w: TicketKey com menos de 32 bytes", ErrConfig)
	}
	if c.Skew <= 0 {
		c.Skew = 90 * time.Second
	}
	if c.LinkTTL <= 0 {
		c.LinkTTL = 12 * time.Hour
	}
	if c.KeyTTL <= 0 {
		c.KeyTTL = 30 * 24 * time.Hour
	}
	if c.TicketTTL <= 0 {
		c.TicketTTL = 120 * time.Second
	}
	if c.SessionCookiePath == "" {
		c.SessionCookiePath = "/"
	}
	for _, n := range c.SessionCookies {
		if n == "" || strings.ContainsAny(n, "=; \t\r\n,") {
			return nil, fmt.Errorf("%w: nome de cookie inválido %q", ErrConfig, n)
		}
	}
	for _, n := range c.SessionHeaders {
		if !headerName(n) || reservedHeader[n] {
			return nil, fmt.Errorf("%w: cabeçalho de sessão inválido %q", ErrConfig, n)
		}
	}
	for _, p := range c.AppWorkers {
		if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, gate.BrowserSigPrefix) || strings.ContainsAny(p, "?#") {
			return nil, fmt.Errorf("%w: caminho de SW inválido %q", ErrConfig, p)
		}
	}
	for _, o := range c.CrossOrigins {
		if !strings.HasPrefix(o, "https://") && !strings.HasPrefix(o, "http://localhost") {
			return nil, fmt.Errorf("%w: origem extra inválida %q", ErrConfig, o)
		}
	}
	st := c.Store
	if st == nil {
		st = NewMemoryStore(c.Clock, c.KeyTTL, 0)
	}
	cross := "[]"
	if len(c.CrossOrigins) > 0 {
		cross = "[" + strings.Join(quoteAll(c.CrossOrigins), ",") + "]"
	}
	sw := "self.__POSSESSIO_BS_CROSS__=" + server.Quote(cross) + ";\n" + swJS
	return &Service{c: c, store: st, sw: sw}, nil
}

// reservedHeader são cabeçalhos que nunca levam a credencial da aplicação: os da própria assinatura, o do DPoP e os
// que o gate ou a borda leem com outro sentido.
var reservedHeader = map[string]bool{"cookie": true, "signature": true, "signature-input": true, "content-digest": true,
	"dpop": true, "host": true, "upgrade": true, "connection": true, "content-length": true, "transfer-encoding": true}

// headerName: nome de cabeçalho em minúsculas, só letras, dígitos e hífen (o gate entrega os nomes assim).
func headerName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func quoteAll(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = server.Quote(s)
	}
	return out
}

func unavailable(err error) error { return fmt.Errorf("%w: bsig: %v", gate.ErrUnavailable, err) }

func first(h map[string][]string, k string) string {
	if v := h[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// navigation diz se o pedido é a navegação de um documento (aba, link, formulário), que o SW ainda não assinou.
func navigation(h map[string][]string) bool {
	if m := first(h, "sec-fetch-mode"); m != "" {
		return m == "navigate"
	}
	return strings.Contains(strings.ToLower(first(h, "accept")), "text/html")
}

func upgrade(h map[string][]string) bool {
	for _, v := range h["upgrade"] {
		if strings.EqualFold(strings.TrimSpace(v), "websocket") {
			return true
		}
	}
	return false
}

func respond(status int, ctype, body string, h map[string]string) gate.SignatureResult {
	out := map[string]string{"content-type": ctype, "cache-control": "no-store", "x-content-type-options": "nosniff"}
	for k, v := range h {
		out[k] = v
	}
	return gate.SignatureResult{Action: gate.SigRespond, Status: status, Body: body, ResponseHeaders: out}
}

func fail(reason string, bound bool) gate.SignatureResult {
	return gate.SignatureResult{Action: gate.SigFail, Reason: "bsig." + reason, Status: 401, Bound: bound}
}

const pageCSP = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Handle decide a assinatura de um pedido de navegador (gate.BrowserSignature).
func (s *Service) Handle(ctx *gate.Context) (gate.SignatureResult, error) {
	r := ctx.Request
	h := r.Headers
	path, query, _ := strings.Cut(r.RawPath, "?")
	if strings.HasPrefix(ctx.Path, gate.BrowserSigPrefix) {
		return s.own(ctx, strings.TrimPrefix(ctx.Path, gate.BrowserSigPrefix))
	}
	origin := strings.TrimSuffix(ctx.HTU, ctx.Path)
	cookies, ambiguous := s.sessionRefs(h)
	if ambiguous {
		// BK-BS38: não se sabe qual credencial a aplicação lê; recusa em qualquer modo
		return fail(RSessionAmbiguous, true), nil
	}

	// Service Worker da própria aplicação (BK-BS40): o script dela vira o invólucro; o original só sai com o marcador
	if s.appWorker(ctx.Path) {
		if strings.EqualFold(first(h, "service-worker"), "script") {
			orig := path + "?" + originalMarker
			if query != "" {
				orig = path + "?" + query + "&" + originalMarker
			}
			body := s.sw + "\nself.__possessioBS.adopt(() => importScripts(" + server.Quote(orig) + "));\n"
			return respond(200, "text/javascript; charset=utf-8", body, map[string]string{"service-worker-allowed": "/", "cache-control": "no-cache"}), nil
		}
		if r.Method == "GET" && hasMarker(query) && !Present(h) {
			return gate.SignatureResult{Action: gate.SigPass}, nil
		}
	}

	if !Present(h) {
		if upgrade(h) {
			return s.ticket(ctx, cookies)
		}
		if navigation(h) {
			// sem SW ainda (primeiro acesso, recarga forçada, armazenamento limpo): a partida instala e recarrega. Nunca
			// encaminha nada à aplicação, então serve também quem tem cookie vinculado.
			return respond(200, "text/html; charset=utf-8", bootHTML, map[string]string{"content-security-policy": pageCSP,
				"referrer-policy": "no-referrer"}), nil
		}
		bound, err := s.anyLinked(cookies)
		if err != nil {
			return gate.SignatureResult{}, err
		}
		if bound {
			return fail(RUnsigned, true), nil
		}
		return fail(RMissing, false), nil
	}

	req := &Signed{Method: r.Method, TargetURI: origin + r.RawPath, Headers: h, Body: r.Body, BodySeen: r.BodySeen}
	p, sig, err := Parse(req)
	if err != nil {
		return s.refused(Reason(err), cookies)
	}
	now := s.c.Clock()
	created := time.Unix(p.Created, 0)
	if created.Before(now.Add(-s.c.Skew)) || created.After(now.Add(s.c.Skew)) ||
		p.Expires != 0 && (time.Unix(p.Expires, 0).Before(now) || p.Expires < p.Created || p.Expires-p.Created > 300) {
		return s.refused(RStale, cookies)
	}
	k, err := s.store.Key(p.KeyID)
	if err != nil {
		return gate.SignatureResult{}, unavailable(err)
	}
	if k == nil {
		return s.refused(RUnknownKey, cookies)
	}
	if k.Origin != origin {
		return s.refused(ROrigin, cookies)
	}
	base, err := Base(req, p)
	if err != nil {
		return s.refused(Reason(err), cookies)
	}
	if !VerifySignature(k.Pub, base, sig) {
		return s.refused(RSignature, cookies)
	}
	// BK-BS15: corpo declarado ou coberto pela assinatura só passa se a borda mostrou o corpo inteiro ao gate
	if HasBody(req) || len(h[HeaderContentDigest]) > 0 {
		if !r.BodySeen {
			return s.refused(RBodyUnseen, cookies)
		}
		if err := CheckDigest(req); err != nil {
			return s.refused(RDigest, cookies)
		}
	}
	// vínculo ao cookie de sessão (BK-BS30..BS33) antes de gastar o nonce
	for _, ref := range cookies {
		linked, err := s.store.Link(ref)
		if err != nil {
			return gate.SignatureResult{}, unavailable(err)
		}
		if linked != "" && linked != k.ID {
			res := fail(RSessionKey, true)
			res.ResponseCookies = s.clearSession()
			return res, nil
		}
	}
	fresh, err := s.c.Replay.FirstSeen("bsig:"+k.ID, p.Nonce, 2*s.c.Skew)
	if err != nil {
		return gate.SignatureResult{}, unavailable(err)
	}
	if !fresh {
		return s.refused(RReplay, cookies)
	}
	for _, ref := range cookies {
		if ctx.Mode == "enforce" {
			got, err := s.store.SetLinkIfAbsent(ref, k.ID, s.c.LinkTTL)
			if err != nil {
				return gate.SignatureResult{}, unavailable(err)
			}
			if got != k.ID { // outro navegador ganhou a corrida
				res := fail(RSessionKey, true)
				res.ResponseCookies = s.clearSession()
				return res, nil
			}
			_ = s.store.TouchLink(ref, s.c.LinkTTL)
		}
	}
	_ = s.store.TouchKey(k.ID, now)
	out := gate.SignatureResult{Action: gate.SigPass, KeyID: k.ID}
	if c := s.issueTicket(h, k.ID, now); c != "" {
		out.ResponseCookies = []string{c}
	}
	return out, nil
}

// refused: assinatura presente e inválida. Com cookie vinculado, recusa em qualquer modo (BK-BS31).
func (s *Service) refused(reason string, cookies []string) (gate.SignatureResult, error) {
	if reason == "" {
		reason = RMalformed
	}
	bound, err := s.anyLinked(cookies)
	if err != nil {
		return gate.SignatureResult{}, err
	}
	return fail(reason, bound), nil
}

func (s *Service) anyLinked(refs []string) (bool, error) {
	for _, ref := range refs {
		l, err := s.store.Link(ref)
		if err != nil {
			return false, unavailable(err)
		}
		if l != "" {
			return true, nil
		}
	}
	return false, nil
}

// maxSessionRefs é o máximo de credenciais de sessão distintas num pedido; acima disso é ambíguo (BK-BS38).
const maxSessionRefs = 8

// sessionRefs devolve o hash de cada credencial de sessão do pedido, nunca o valor: cada cookie de sessão
// configurado (pelo nome e valor, BK-BS30) e, com cabeçalhos de sessão configurados, cada valor de credencial sem
// o esquema, comum ao cabeçalho e ao cookie (BK-BS34..BS37). ambiguous: cabeçalho de sessão repetido, valor de
// cabeçalho de sessão com vírgula (repetidos juntados pelo Envoy, ST-954) ou mais de maxSessionRefs credenciais.
func (s *Service) sessionRefs(h map[string][]string) (refs []string, ambiguous bool) {
	seen := map[string]bool{}
	distinct := map[string]bool{} // credenciais distintas (cookie e cabeçalho com o mesmo valor contam uma vez)
	add := func(prefix, v string) {
		distinct[v] = true
		sum := sha256.Sum256([]byte(prefix + v))
		ref := base64.RawURLEncoding.EncodeToString(sum[:])
		if !seen[ref] {
			seen[ref] = true
			refs = append(refs, ref)
		}
	}
	creds := len(s.c.SessionHeaders) > 0
	if len(s.c.SessionCookies) > 0 {
		want := map[string]bool{}
		for _, n := range s.c.SessionCookies {
			want[n] = true
		}
		for _, hv := range h["cookie"] {
			for _, part := range strings.Split(hv, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
				if !ok || !want[k] || v == "" {
					continue
				}
				add("possessio-bs\n"+k+"\n", v)
				if creds {
					add("possessio-bs-cred\n", v)
				}
			}
		}
	}
	for _, n := range s.c.SessionHeaders {
		vs := h[n]
		if len(vs) > 1 {
			return nil, true
		}
		if len(vs) == 1 {
			// O Envoy entrega ao gate cabeçalhos repetidos juntados por vírgula num valor só (ST-954), e a aplicação
			// pode ler só o primeiro: valor com vírgula é ambíguo como o cabeçalho repetido.
			if strings.Contains(vs[0], ",") {
				return nil, true
			}
			if v := credential(n, vs[0]); v != "" {
				add("possessio-bs-cred\n", v)
			}
		}
	}
	if len(distinct) > maxSessionRefs {
		return nil, true
	}
	return refs, false
}

// credential tira os espaços em volta e, só no Authorization, o esquema ("Bearer x" → "x"); nos outros cabeçalhos
// o valor fica inteiro ("tok lixo" é outra credencial, não "lixo").
func credential(name, v string) string {
	v = strings.TrimSpace(v)
	if name != "authorization" {
		return v
	}
	if _, rest, ok := strings.Cut(v, " "); ok {
		if rest = strings.TrimSpace(rest); rest != "" {
			return rest
		}
	}
	return v
}

func (s *Service) clearSession() []string {
	var out []string
	for _, n := range s.c.SessionCookies {
		c := n + "=; Path=" + s.c.SessionCookiePath + "; Max-Age=0; HttpOnly; SameSite=Lax"
		if !s.c.Insecure {
			c += "; Secure"
		}
		out = append(out, c)
	}
	return out
}

func (s *Service) appWorker(p string) bool {
	for _, w := range s.c.AppWorkers {
		if gate.RouteKey(w) == gate.RouteKey(p) {
			return true
		}
	}
	return false
}

func hasMarker(q string) bool {
	for _, part := range strings.Split(q, "&") {
		if part == originalMarker {
			return true
		}
	}
	return false
}

// ---- bilhete do WebSocket (BK-BS50..BS52) ----

func (s *Service) ticketMAC(keyID string, exp int64) string {
	m := hmac.New(sha256.New, s.c.TicketKey)
	m.Write([]byte("possessio-bs-ws\n" + keyID + "\n" + strconv.FormatInt(exp, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Service) parseTicket(h map[string][]string) (keyID string, exp int64, ok bool) {
	for _, hv := range h["cookie"] {
		for _, part := range strings.Split(hv, ";") {
			k, v, found := strings.Cut(strings.TrimSpace(part), "=")
			if !found || k != TicketCookie {
				continue
			}
			if ok { // repetido: ambíguo
				return "", 0, false
			}
			f := strings.Split(v, ".")
			if len(f) != 3 || len(f[0]) != 43 {
				return "", 0, false
			}
			n, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil || !hmac.Equal([]byte(f[2]), []byte(s.ticketMAC(f[0], n))) {
				return "", 0, false
			}
			keyID, exp, ok = f[0], n, true
		}
	}
	return
}

// issueTicket renova o bilhete quando falta menos da metade do prazo (ou não há bilhete desta chave).
func (s *Service) issueTicket(h map[string][]string, keyID string, now time.Time) string {
	if s.c.TicketKey == nil {
		return ""
	}
	if k, exp, ok := s.parseTicket(h); ok && k == keyID && time.Unix(exp, 0).Sub(now) > s.c.TicketTTL/2 {
		return ""
	}
	exp := now.Add(s.c.TicketTTL).Unix()
	c := TicketCookie + "=" + keyID + "." + strconv.FormatInt(exp, 10) + "." + s.ticketMAC(keyID, exp) +
		"; Path=/; Max-Age=" + strconv.Itoa(int(s.c.TicketTTL/time.Second)) + "; HttpOnly; Secure; SameSite=Strict"
	return c // __Host- exige Secure; os navegadores aceitam Secure em http://localhost
}

func (s *Service) ticket(ctx *gate.Context, cookies []string) (gate.SignatureResult, error) {
	if s.c.TicketKey == nil {
		return s.refused(RTicket, cookies)
	}
	keyID, exp, ok := s.parseTicket(ctx.Request.Headers)
	if !ok || time.Unix(exp, 0).Before(s.c.Clock()) {
		return s.refused(RTicket, cookies)
	}
	k, err := s.store.Key(keyID)
	if err != nil {
		return gate.SignatureResult{}, unavailable(err)
	}
	if k == nil || k.Origin != strings.TrimSuffix(ctx.HTU, ctx.Path) {
		return s.refused(RTicket, cookies)
	}
	for _, ref := range cookies {
		l, err := s.store.Link(ref)
		if err != nil {
			return gate.SignatureResult{}, unavailable(err)
		}
		if l != "" && l != keyID {
			return fail(RSessionKey, true), nil
		}
	}
	return gate.SignatureResult{Action: gate.SigPass, KeyID: keyID, ChallengeExempt: true}, nil
}

// ---- caminhos próprios (BK-BS01..BS08) ----

func (s *Service) own(ctx *gate.Context, rest string) (gate.SignatureResult, error) {
	m := strings.ToUpper(ctx.Request.Method)
	switch {
	case rest == "sw.js" && m == "GET":
		return respond(200, "text/javascript; charset=utf-8", s.sw, map[string]string{"service-worker-allowed": "/",
			"cache-control": "no-cache", "content-security-policy": "default-src 'none'; script-src 'self'; connect-src 'self' " +
				strings.Join(s.c.CrossOrigins, " ")}), nil
	case rest == "boot.js" && m == "GET":
		return respond(200, "text/javascript; charset=utf-8", bootJS, map[string]string{"cache-control": "no-cache"}), nil
	case rest == "start" && m == "GET":
		return respond(200, "text/html; charset=utf-8", bootHTML, map[string]string{"content-security-policy": pageCSP,
			"referrer-policy": "no-referrer"}), nil
	case rest == "challenge" && m == "GET":
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			return gate.SignatureResult{}, unavailable(err)
		}
		n := base64.RawURLEncoding.EncodeToString(b)
		if err := s.store.PutChallenge(n, 2*time.Minute); err != nil {
			return gate.SignatureResult{}, unavailable(err)
		}
		return respond(200, "application/json", `{"nonce":"`+n+`","now":`+strconv.FormatInt(s.c.Clock().Unix(), 10)+`}`, nil), nil
	case rest == "register" && m == "POST":
		return s.register(ctx)
	case rest == "report" && m == "POST":
		return respond(204, "text/plain", "", nil), nil
	}
	return respond(404, "application/json", `{"error":"not_found"}`, nil), nil
}

func bad(reason string) gate.SignatureResult {
	r := respond(400, "application/json", `{"error":"invalid_request","reason":"bsig.`+reason+`"}`, nil)
	r.Reason = "bsig." + reason
	return r
}

// register aceita a chave pública depois da prova de posse sobre um desafio de uso único (BK-BS20..BS23).
func (s *Service) register(ctx *gate.Context) (gate.SignatureResult, error) {
	r := ctx.Request
	if !r.BodySeen || len(r.Body) == 0 || len(r.Body) > 4096 {
		return bad(RRegistration), nil
	}
	obj, err := jsonstrict.ParseObject(string(r.Body))
	if err != nil {
		return bad(RRegistration), nil
	}
	nonce, _ := obj["nonce"].(string)
	sigS, _ := obj["sig"].(string)
	pub, err := server.P256PublicKey(obj["jwk"])
	if err != nil || nonce == "" || sigS == "" {
		return bad(RRegistration), nil
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigS)
	if err != nil || len(sig) != 64 {
		return bad(RRegistration), nil
	}
	origin := strings.TrimSuffix(ctx.HTU, ctx.Path)
	if !VerifySignature(pub, "possessio-bs-register\n"+nonce+"\n"+origin, sig) {
		return bad(RRegistration), nil
	}
	ok, err := s.store.ConsumeChallenge(nonce)
	if err != nil {
		return gate.SignatureResult{}, unavailable(err)
	}
	if !ok {
		return bad(RRegistration), nil
	}
	jwk := obj["jwk"].(map[string]any)
	id, err := server.Thumbprint(map[string]any{"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]})
	if err != nil {
		return bad(RRegistration), nil
	}
	now := s.c.Clock()
	if err := s.store.PutKey(Key{ID: id, Pub: pub, Origin: origin, Created: now, LastSeen: now}); err != nil {
		return gate.SignatureResult{}, unavailable(err)
	}
	res := respond(200, "application/json", `{"keyid":"`+id+`","now":`+strconv.FormatInt(now.Unix(), 10)+`}`, nil)
	res.KeyID = id
	return res, nil
}
