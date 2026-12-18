// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package gatehost liga o re-onboarding (go/reonboard, S-0018) ao gate (go/gate): é o gate.BrowserFlow das
// rotas "require": "reonboard". O gate prova o aparelho nativo, roda guard, deceive e o desafio anti-robô e só
// então chama o Host, que:
//
//   - termina o DBSC do navegador (registro e refresh em /.possessio/dbsc/*, com go/dbsc) e entrega ao motor o
//     thumbprint da chave provada no pedido;
//   - deixa o motor decidir a rota: nas rotas protegidas e públicas o motor só decide (HostForwards) e o gate
//     encaminha pelo próprio ext_authz, sem os cookies do Possessio; nas rotas próprias, no POST de login e no
//     logout o motor vai à aplicação pelo HTTPUpstream e o gate responde no lugar do backend, com todos os
//     Set-Cookie;
//   - traduz o desafio anti-robô em sinal S5 da sessão de passkey só quando a prova foi forjada ou repetida;
//   - responde com a zona de engano (go/deceive/zone) quando o motor desvia o aparelho (BK-O64), sem encaminhar;
//   - leva ao motor a postura e a política de aparelho do bundle assinado do plano de controle (Apply, BK-O18).
//
// Estado em memória (sessões, vínculos, DBSC): uma réplica do gate, ou sessões presas por __Host-pk, até o
// armazenamento compartilhado (reonboard.md §12, ST-261).
package gatehost

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/dbsc"
	"possessiosec.com/possessio/go/deceive/zone"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/reonboard"
	"possessiosec.com/possessio/go/server"
)

// Caminhos e cookies do DBSC do navegador. Os cookies começam com __Host-possessio-, que o motor tira de todo
// pedido à aplicação (reonboard.StripOwnCookies).
const (
	DBSCRegisterPath = "/.possessio/dbsc/register"
	DBSCRefreshPath  = "/.possessio/dbsc/refresh"
	AnchorCookie     = "__Host-possessio-dbsc"       // âncora da sessão DBSC (o "cookie longo" do go/dbsc)
	BoundCookieName  = "__Host-possessio-dbsc-bound" // cookie curto do DBSC
	anchorLifetime   = 12 * time.Hour
	dbscSubject      = "reonboard"
	maxUpstreamBody  = 1 << 20
)

// ErrConfig recusa a montagem.
var ErrConfig = errors.New("gatehost: configuração inválida")

// Engine é o que o Host usa do reonboard.Engine.
type Engine interface {
	Handle(ctx context.Context, r reonboard.Request) reonboard.Response
	Answers(method, path string) bool
	ReportSession(sig reonboard.Signal, h http.Header, source string)
}

// deviceReporter é o motor que recebe também a chave DBSC provada no pedido (reonboard.Engine cumpre).
type deviceReporter interface {
	ReportSessionDevice(sig reonboard.Signal, h http.Header, dbsc, source string)
}

// Decoy é a zona de engano no processo do gate (zone.Zone cumpre).
type Decoy interface {
	Handle(req zone.ZoneRequest) zone.Handled
}

// Host é o gate.BrowserFlow do re-onboarding.
type Host struct {
	eng   Engine
	dbsc  *dbsc.Server
	decoy Decoy
}

// WithDecoy liga a zona de engano: o aparelho que o motor desvia recebe as respostas falsas dela (BK-O64). Sem zona,
// o desvio vira a recusa de sempre.
func (h *Host) WithDecoy(d Decoy) *Host {
	h.decoy = d
	return h
}

// New monta o Host. d nil: sem DBSC (em paranoia todo navegador é recusado como sem suporte, BK-O71). O cookie
// curto do DBSC precisa do prefixo __Host-possessio-, senão iria à aplicação.
func New(e Engine, d *dbsc.Server) (*Host, error) {
	if e == nil || d != nil && !strings.HasPrefix(d.CookieName(), "__Host-possessio-") {
		return nil, ErrConfig
	}
	return &Host{eng: e, dbsc: d}, nil
}

// NewDBSC monta o servidor DBSC do navegador com o cookie curto do Host; key ≥ 32 bytes, igual em todas as réplicas.
func NewDBSC(clock server.Clock, key []byte) (*dbsc.Server, error) {
	return dbsc.New(dbsc.Config{Clock: clock, CookieKey: key, CookieName: BoundCookieName})
}

// Requirement implementa gate.BrowserFlow.
func (h *Host) Requirement() string { return "reonboard" }

// Report implementa gate.BrowserFlow. Mapeamento do desafio anti-robô (S-0032/S-0033) para os sinais do
// re-onboarding (BK-O60): prova de trabalho forjada (challenge.INVALID) ou repetida (challenge.REPLAY) num pedido
// com sessão de passkey é adulteração ligada à sessão, S5, e a conta é desafiada de novo (com o teto do BK-O62).
// Desafio pedido, vencido, fraco ou múltiplo é o normal sob ataque ou de um cliente lento e não vira sinal; a
// pontuação de risco sozinha também não (ela nunca recusa, S-0033).
func (h *Host) Report(c *gate.Context, reason string) {
	if reason != "challenge.INVALID" && reason != "challenge.REPLAY" {
		return
	}
	hdr := header(c.Request)
	if dr, ok := h.eng.(deviceReporter); ok {
		dr.ReportSessionDevice(reonboard.S5, hdr, h.peekDBSC(hdr), c.Request.SourceAddress)
		return
	}
	h.eng.ReportSession(reonboard.S5, hdr, c.Request.SourceAddress)
}

// peekDBSC devolve o thumbprint da chave DBSC só se o pedido a provou agora (cookie curto válido); não oferece
// refresh nem muda estado.
func (h *Host) peekDBSC(hdr http.Header) string {
	if h.dbsc == nil {
		return ""
	}
	anchor := cookieValue(hdr, AnchorCookie)
	if anchor == "" {
		return ""
	}
	a, err := h.dbsc.Authorize(anchor, cookieValue(hdr, BoundCookieName))
	if err != nil || a.Status != dbsc.Authorized {
		return ""
	}
	return a.Session.JKT
}

type upstreamKey struct{}

// Handle implementa gate.BrowserFlow.
func (h *Host) Handle(c *gate.Context, device bool) (gate.Decision, error) {
	req := c.Request
	hdr := header(req)
	method := strings.ToUpper(req.Method) // o gate casa a rota com o método em maiúsculas; o motor compara assim
	switch c.Path {
	case DBSCRegisterPath, DBSCRefreshPath:
		if h.dbsc == nil {
			return answer(404, `{"error":"not_found"}`), nil
		}
		return h.dbscEndpoint(c.Path, method, hdr)
	}
	if h.eng.Answers(method, c.Path) && bodyDeclared(hdr) && !req.BodySeen {
		// o ext_authz sem with_request_body (ou com corpo parcial) não deixa o motor ler o formulário: falha fechado
		d := answer(503, `{"error":"temporarily_unavailable","reason":"unavailable.REONBOARD_BODY"}`)
		d.Kind, d.Reason = "deny", "unavailable.REONBOARD_BODY"
		d.ResponseHeaders["retry-after"] = "5"
		return d, nil
	}
	jkt, refresh, err := h.verifiedDBSC(hdr)
	if err != nil || refresh != nil {
		if refresh != nil {
			return *refresh, nil
		}
		return gate.Decision{}, err
	}
	query := ""
	if i := strings.IndexByte(req.RawPath, '?'); i >= 0 {
		query = req.RawPath[i+1:]
	}
	var body []byte
	if req.BodySeen {
		body = req.Body
	}
	ctx := context.WithValue(context.Background(), upstreamKey{}, c.Upstream)
	devKey := ""
	if device && c.JKT != nil && *c.JKT != "" {
		devKey = "dpop:" + *c.JKT // BK-O59: o app nativo é o aparelho da chave DPoP provada
	}
	resp := h.eng.Handle(ctx, reonboard.Request{Method: method, Path: c.Path, RawQuery: query, Header: hdr, Body: body,
		DBSC: jkt, Device: device, DeviceKey: devKey, Source: req.SourceAddress, Mode: reonboard.Mode(c.Mode), HostForwards: true})
	if resp.Header == nil {
		resp.Header = http.Header{}
	}
	if resp.Divert && h.decoy != nil {
		return h.divert(req, c.Path, query, resp), nil
	}
	var extra []string
	if resp.RegisterDBSC && h.dbsc != nil {
		if extra, err = h.offerDBSC(resp.Header); err != nil {
			return gate.Decision{}, err
		}
	}
	if resp.EndDBSC && h.dbsc != nil {
		extra = append(extra, h.endDBSC(hdr)...)
	}
	headers, cookies := split(resp.Header)
	cookies = append(cookies, extra...)
	if resp.Deferred {
		d := gate.Decision{Forward: true, ResponseHeaders: headers, ResponseCookies: cookies}
		if v := reonboard.StripOwnCookies(hdr).Get("Cookie"); v != "" {
			d.Set = map[string]string{"cookie": v}
		} else {
			d.Remove = []string{"cookie"}
		}
		return d, nil
	}
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	return gate.Decision{Kind: "respond", Status: status, ResponseHeaders: headers, ResponseCookies: cookies, Body: string(resp.Body)}, nil
}

// divert responde com a zona de engano no lugar da aplicação (BK-O64). Nenhum cookie do Possessio nem da aplicação
// sai; a zona recebe só o id opaco do desvio, a origem truncada e o caminho, nunca cookie, token ou corpo. O plano de
// latência e gotejamento da zona não roda aqui (o ext_authz não pode segurar a resposta): fica o conteúdo.
func (h *Host) divert(req *gate.CheckRequest, path, query string, resp reonboard.Response) gate.Decision {
	pq := path
	if query != "" {
		pq += "?" + query
	}
	z := h.decoy.Handle(zone.ZoneRequest{SessionID: resp.DivertID, Source: reonboard.TruncateSource(req.SourceAddress),
		Signal: "reonboard." + string(resp.DivertSignal), Method: strings.ToUpper(req.Method), PathAndQuery: pq})
	headers := map[string]string{}
	for k, v := range z.Response.Headers {
		if l := strings.ToLower(k); l != "set-cookie" {
			headers[l] = v
		}
	}
	if headers["cache-control"] == "" {
		headers["cache-control"] = "no-store"
	}
	status := z.Response.Status
	if status < 100 || status > 599 {
		status = http.StatusOK
	}
	return gate.Decision{Kind: "respond", Status: status, Reason: "reonboard.DIVERT", ResponseHeaders: headers, Body: string(z.Response.Body)}
}

// header devolve os cabeçalhos do pedido como http.Header (o gate os guarda em minúsculas).
func header(r *gate.CheckRequest) http.Header {
	h := http.Header{}
	for k, vs := range r.Headers {
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	return h
}

func bodyDeclared(h http.Header) bool {
	if h.Get("Transfer-Encoding") != "" {
		return true
	}
	n, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64)
	return err == nil && n > 0
}

// split separa os Set-Cookie (um por item) dos outros cabeçalhos (minúsculos, valores juntos por vírgula).
func split(h http.Header) (map[string]string, []string) {
	out := map[string]string{}
	var cookies []string
	for k, vs := range h {
		if strings.EqualFold(k, "Set-Cookie") {
			cookies = append(cookies, vs...)
			continue
		}
		out[strings.ToLower(k)] = strings.Join(vs, ", ")
	}
	return out, cookies
}

func answer(status int, body string) gate.Decision {
	return gate.Decision{Kind: "respond", Status: status, Body: body,
		ResponseHeaders: map[string]string{"content-type": "application/json", "cache-control": "no-store"}}
}

// cookieValue devolve o cookie só se vier exatamente uma vez (como o motor e o go/dbsc).
func cookieValue(h http.Header, name string) string {
	var vals []string
	for _, line := range h.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && k == name {
				vals = append(vals, v)
			}
		}
	}
	if len(vals) != 1 {
		return ""
	}
	return vals[0]
}

// verifiedDBSC devolve o thumbprint da chave DBSC provada no pedido (cookie curto válido da sessão ligada à
// âncora), ou "". Com a sessão viva e o cookie curto vencido, devolve o desafio de refresh: nunca autoriza só com
// a âncora (BK-D3).
func (h *Host) verifiedDBSC(hdr http.Header) (string, *gate.Decision, error) {
	if h.dbsc == nil {
		return "", nil, nil
	}
	anchor := cookieValue(hdr, AnchorCookie)
	if anchor == "" {
		return "", nil, nil
	}
	a, err := h.dbsc.Authorize(anchor, cookieValue(hdr, BoundCookieName))
	if err != nil {
		return "", nil, err
	}
	switch a.Status {
	case dbsc.Authorized:
		return a.Session.JKT, nil, nil
	case dbsc.RefreshRequired:
		ch, err := h.dbsc.OfferRefresh(a.Session.ID)
		var de *dbsc.Error
		if errors.As(err, &de) {
			return "", nil, nil // revogada entre uma chamada e outra: sem DBSC
		}
		if err != nil {
			return "", nil, err
		}
		d := answer(http.StatusUnauthorized, `{"error":"dbsc_refresh_required"}`)
		d.Kind, d.Reason = "challenge", "dbsc.REFRESH_REQUIRED"
		d.ResponseHeaders[strings.ToLower(dbsc.WireChallengeHeader)] = dbsc.ChallengeHeaderValue(ch, a.Session.ID)
		return "", &d, nil
	}
	return "", nil, nil
}

// offerDBSC cria a âncora e pede ao navegador o registro da chave DBSC (BK-O70, BK-O72).
func (h *Host) offerDBSC(resp http.Header) ([]string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	anchor := base64.RawURLEncoding.EncodeToString(b)
	offer, err := h.dbsc.OfferRegistration(dbscSubject, anchor)
	if err != nil {
		return nil, err
	}
	v, err := dbsc.RegistrationHeaderValue(offer, DBSCRegisterPath)
	if err != nil {
		return nil, err
	}
	resp.Set(dbsc.WireRegistrationHeader, v)
	return []string{AnchorCookie + "=" + anchor + "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=" +
		strconv.Itoa(int(anchorLifetime/time.Second))}, nil
}

// endDBSC encerra a sessão DBSC da âncora e apaga os dois cookies (BK-O45). Se o armazenamento falhar, os cookies
// saem mesmo assim e o erro vai ao log: a sessão do motor e a da aplicação já acabaram.
func (h *Host) endDBSC(hdr http.Header) []string {
	if anchor := cookieValue(hdr, AnchorCookie); anchor != "" {
		if err := h.dbsc.RevokeLinked(anchor, dbsc.Logout); err != nil {
			log.Printf("gatehost: revogação do DBSC falhou: %v", err)
		}
	}
	return []string{dbsc.ClearHeader(AnchorCookie), dbsc.ClearHeader(BoundCookieName)}
}

// dbscEndpoint atende o registro e o refresh do DBSC (protocolo do navegador, W3C 8.5: Secure-Session-Response com o
// JWT assinado pela chave; no refresh, Sec-Secure-Session-Id e primeiro um 403 com o Secure-Session-Challenge).
func (h *Host) dbscEndpoint(path, method string, hdr http.Header) (gate.Decision, error) {
	if method != http.MethodPost {
		return answer(http.StatusMethodNotAllowed, `{"error":"method_not_allowed"}`), nil
	}
	jwt := hdr.Get(dbsc.WireResponseHeader)
	var de *dbsc.Error
	if path == DBSCRegisterPath {
		reg, err := h.dbsc.Register(jwt, dbsc.Unknown)
		if errors.As(err, &de) {
			return answer(http.StatusBadRequest, `{"error":"dbsc_refused"}`), nil
		}
		if err != nil {
			return gate.Decision{}, err
		}
		d := answer(http.StatusOK, sessionConfig(reg.Session.ID))
		d.ResponseCookies = []string{reg.Cookie.SetCookieHeader()}
		return d, nil
	}
	sid := hdr.Get(dbsc.WireSessionIDHeader)
	if jwt == "" {
		ch, err := h.dbsc.OfferRefresh(sid)
		if errors.As(err, &de) {
			return answer(http.StatusForbidden, `{"error":"dbsc_refused"}`), nil
		}
		if err != nil {
			return gate.Decision{}, err
		}
		d := answer(http.StatusForbidden, `{"error":"dbsc_challenge"}`)
		d.ResponseHeaders[strings.ToLower(dbsc.WireChallengeHeader)] = dbsc.ChallengeHeaderValue(ch, sid)
		return d, nil
	}
	c, err := h.dbsc.Refresh(sid, jwt)
	if errors.As(err, &de) {
		return answer(http.StatusForbidden, `{"error":"dbsc_refused"}`), nil
	}
	if err != nil {
		return gate.Decision{}, err
	}
	d := answer(http.StatusOK, sessionConfig(sid))
	d.ResponseCookies = []string{c.SetCookieHeader()}
	return d, nil
}

// sessionConfig é a configuração da sessão que o navegador guarda depois do registro (DBSC, W3C).
func sessionConfig(id string) string {
	return `{"session_identifier":` + server.Quote(id) + `,"refresh_url":"` + DBSCRefreshPath + `","scope":{"include_site":false},` +
		`"credentials":[{"type":"cookie","name":"` + BoundCookieName + `","attributes":"Path=/; Secure; HttpOnly; SameSite=Lax"}]}`
}

// ---- aplicação legada ----

// HTTPUpstream é a aplicação legada por HTTP, para o que o motor leva ele mesmo (login, logout, fim da sessão da
// aplicação, a verificação de credenciais do onboarding). Não segue redirecionamento, tem prazo e limita a resposta.
type HTTPUpstream struct {
	base   url.URL
	client *http.Client
}

// NewHTTPUpstream aceita só http(s)://host[:porta], sem caminho, query nem credenciais.
func NewHTTPUpstream(base string, timeout time.Duration) (*HTTPUpstream, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || timeout <= 0 {
		return nil, ErrConfig
	}
	return &HTTPUpstream{base: url.URL{Scheme: u.Scheme, Host: u.Host},
		client: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// hop são cabeçalhos de salto, que não seguem para a aplicação.
var hop = map[string]bool{"connection": true, "keep-alive": true, "proxy-connection": true, "proxy-authorization": true, "te": true,
	"trailer": true, "transfer-encoding": true, "upgrade": true, "host": true, "content-length": true, "x-forwarded-client-cert": true}

// Do implementa reonboard.Upstream. Os cabeçalhos possessio-* e x-possessio-* do cliente nunca seguem; os que o
// gate escreveria nesta passagem (a asserção possessio-context) vão junto.
func (u *HTTPUpstream) Do(ctx context.Context, r reonboard.Request) (reonboard.Response, error) {
	if !strings.HasPrefix(r.Path, "/") {
		return reonboard.Response{}, ErrConfig
	}
	target := u.base
	p, err := url.PathUnescape(r.Path)
	if err != nil {
		return reonboard.Response{}, err
	}
	target.Path, target.RawPath, target.RawQuery = p, r.Path, r.RawQuery
	req, err := http.NewRequestWithContext(ctx, r.Method, target.String(), bytes.NewReader(r.Body))
	if err != nil {
		return reonboard.Response{}, err
	}
	for k, vs := range r.Header {
		l := strings.ToLower(k)
		if hop[l] || strings.HasPrefix(l, "possessio-") || strings.HasPrefix(l, "x-possessio-") {
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if set, ok := ctx.Value(upstreamKey{}).(map[string]string); ok {
		for k, v := range set {
			req.Header.Set(k, v)
		}
	}
	if r.Source != "" {
		req.Header.Set("X-Forwarded-For", r.Source)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return reonboard.Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBody+1))
	if err != nil {
		return reonboard.Response{}, err
	}
	if len(body) > maxUpstreamBody {
		return reonboard.Response{}, errors.New("gatehost: resposta da aplicação grande demais")
	}
	return reonboard.Response{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: body}, nil
}

// ---- postura local ----

// localSigner assina a postura lida da configuração local do gate (sem o membro posture no bundle do sync).
var localSigner = reonboard.Signer{Role: reonboard.RoleLocal, Kid: "local-config"}

// PostureChange lê a postura da configuração local: {"posture":"normal"|"paranoia","owner":…,"reviewBy":RFC 3339,
// "lookbackDays":0..90,"crsLevel":1..4}. Paranoia exige dono e prazo de revisão. Assinada como local: entrar ou
// apertar vale com ela; sair da paranoia em execução exige a segunda assinatura (reonboard.ApplyPosture).
func PostureChange(raw []byte) (reonboard.PostureChange, error) {
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return reonboard.PostureChange{}, ErrConfig
	}
	for k := range m {
		switch k {
		case "posture", "owner", "reviewBy", "lookbackDays", "crsLevel":
		default:
			return reonboard.PostureChange{}, ErrConfig
		}
	}
	p, _ := m["posture"].(string)
	ch := reonboard.PostureChange{Posture: reonboard.Posture(p), Signers: []reonboard.Signer{localSigner}}
	switch ch.Posture {
	case reonboard.Normal:
		return ch, nil
	case reonboard.Paranoia:
	default:
		return reonboard.PostureChange{}, ErrConfig
	}
	ch.Owner, _ = m["owner"].(string)
	rb, _ := m["reviewBy"].(string)
	if ch.ReviewBy, err = time.Parse(time.RFC3339, rb); err != nil || strings.TrimSpace(ch.Owner) == "" {
		return reonboard.PostureChange{}, ErrConfig
	}
	if v, has := m["lookbackDays"]; has {
		n, ok := v.(int64)
		if !ok || n < 0 || n > 90 {
			return reonboard.PostureChange{}, ErrConfig
		}
		ch.Lookback = time.Duration(n) * 24 * time.Hour
	}
	if v, has := m["crsLevel"]; has {
		n, ok := v.(int64)
		if !ok || n < 1 || n > 4 {
			return reonboard.PostureChange{}, ErrConfig
		}
		ch.CRSLevel = int(n)
	}
	return ch, nil
}
