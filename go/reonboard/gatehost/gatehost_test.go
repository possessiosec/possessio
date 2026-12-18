// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gatehost

// Integração gate + re-onboarding pelo ext_authz do Envoy (reonboard.md §12): o pedido entra como o Envoy o manda
// (envoy.Request), passa pelo core.Adapter e pelo gate.Check, chega ao Host e ao reonboard.Engine de verdade, e a
// resposta sai como o Envoy a aplicaria (envoy.Response). A aplicação legada é um servidor HTTP de teste.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/adapter/envoy"
	"possessiosec.com/possessio/go/dbsc"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/reonboard"
	"possessiosec.com/possessio/go/server"
)

const origin = "https://app.example.com"

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Sleep(_ context.Context, d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}
func (c *clock) advance(d time.Duration) { c.Sleep(context.Background(), d) }

type directory struct{}

func (directory) Lookup(_ context.Context, login string) (reonboard.DirEntry, bool, error) {
	if login == "alicemartins" {
		return reonboard.DirEntry{Email: "alicemartins@example.com"}, true, nil
	}
	return reonboard.DirEntry{}, false, nil
}

type relay struct{}

func (relay) Send(context.Context, reonboard.Message) error { return nil }

type sink struct {
	mu     sync.Mutex
	events []reonboard.Event
}

func (s *sink) Signal(e reonboard.Event)        { s.mu.Lock(); s.events = append(s.events, e); s.mu.Unlock() }
func (s *sink) Audit(string, map[string]string) {}
func (s *sink) Alarm(string)                    {}

// legacy é a aplicação legada: login por formulário, logout, e o eco dos cabeçalhos que recebeu.
type legacy struct {
	mu   sync.Mutex
	seen []*http.Request
}

func (l *legacy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	l.mu.Lock()
	l.seen = append(l.seen, r)
	l.mu.Unlock()
	switch r.URL.Path {
	case "/login":
		v, _ := url.ParseQuery(string(body))
		if v.Get("username") != "alicemartins" || v.Get("password") != "pw" {
			_, _ = io.WriteString(w, "login failed")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "app_session", Value: "sess-alice", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		http.SetCookie(w, &http.Cookie{Name: "app_pref", Value: "pt", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		w.Header().Set("Location", "/home")
		w.WriteHeader(302)
	case "/logout":
		http.SetCookie(w, &http.Cookie{Name: "app_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		w.WriteHeader(302)
	default:
		_, _ = io.WriteString(w, "ok")
	}
}

func (l *legacy) last() *http.Request {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.seen) == 0 {
		return nil
	}
	return l.seen[len(l.seen)-1]
}

func (l *legacy) count() int { l.mu.Lock(); defer l.mu.Unlock(); return len(l.seen) }

type world struct {
	t     *testing.T
	clock *clock
	eng   *reonboard.Engine
	sink  *sink
	app   *legacy
	dbsc  *dbsc.Server
	adapt *core.Adapter
	host  *Host
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, clock: &clock{t: time.Unix(1_800_000_000, 0).UTC()}, sink: &sink{}, app: &legacy{}}
	srv := httptest.NewServer(w.app)
	t.Cleanup(srv.Close)
	up, err := NewHTTPUpstream(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	w.eng, err = reonboard.New(reonboard.Config{AppName: "Example App", OfficialAddress: "app.example.com", RPID: "app.example.com",
		Origins: []string{origin}, LoginPath: "/login", LogoutPath: "/logout", SessionCookie: "app_session",
		LoginField: reonboard.LoginField{Name: "username", Fold: true, Trim: true}, PublicPaths: []string{"/static/**"},
		PseudonymKey: bytes.Repeat([]byte{0x5a}, 32), CodeKey: bytes.Repeat([]byte{0x6b}, 32), MinDelay: time.Millisecond},
		reonboard.Deps{Upstream: up, Directory: directory{}, Relay: relay{}, Store: reonboard.NewMemoryStore(), Clock: w.clock, Sink: w.sink})
	if err != nil {
		t.Fatal(err)
	}
	w.dbsc, err = NewDBSC(w.clock.Now, bytes.Repeat([]byte{0x33}, 32))
	if err != nil {
		t.Fatal(err)
	}
	w.host, err = New(w.eng, w.dbsc)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         map[string]any{"issuer": "https://idp.example.com", "audience": "api", "jwksUri": "https://idp.example.com/jwks"},
		"defaultOrigin": origin,
		"callers":       []any{map[string]any{"id": "envoy", "edge": true}},
		"routes":        []any{map[string]any{"id": "legacy", "match": "/**", "backend": "legacy", "require": "reonboard"}},
	})
	cfg, err := gate.ParseConfig(string(raw), w.clock.Now(), map[string]bool{"reonboard": true})
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g := gate.NewWith(cfg, w.clock.Now, server.NewMemoryReplayCache(w.clock.Now), &gate.MemoryRegistry{},
		server.AssertionKey{Kid: "k", Priv: priv}, gate.Options{Browser: w.host, JwksFetch: func() (string, error) { return `{"keys":[]}`, nil }})
	w.adapt = &core.Adapter{Gate: core.InProcess{Gate: g}}
	return w
}

func (w *world) paranoia() {
	w.t.Helper()
	ch, err := PostureChange([]byte(`{"posture":"paranoia","owner":"ops","reviewBy":"` +
		w.clock.Now().Add(7*24*time.Hour).Format(time.RFC3339) + `"}`))
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.eng.SetPosture(ch); err != nil {
		w.t.Fatal(err)
	}
}

// browser guarda cookies como o navegador e fala com o gate como o Envoy.
type browser struct {
	w   *world
	jar map[string]string
}

func (w *world) browser() *browser { return &browser{w: w, jar: map[string]string{}} }

type result struct {
	resp    *authv3.CheckResponse
	status  int
	headers map[string][]string
	body    string
	allowed bool
	set     map[string]string
	remove  []string
}

func (b *browser) do(method, path string, headers map[string]string, body string) result {
	b.w.t.Helper()
	h := map[string]string{"accept": "text/html", "user-agent": "test", "x-request-id": "rid"}
	var parts []string
	for k, v := range b.jar {
		parts = append(parts, k+"="+v)
	}
	if len(parts) > 0 {
		h["cookie"] = strings.Join(parts, "; ")
	}
	if body != "" {
		h["content-type"] = "application/x-www-form-urlencoded"
		h["content-length"] = strconv.Itoa(len(body))
	}
	for k, v := range headers {
		if v == "" {
			delete(h, k)
		} else {
			h[k] = v
		}
	}
	creq := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Source: &authv3.AttributeContext_Peer{},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{Id: "rid", Method: method, Path: path,
			Host: "app.example.com", Headers: h, RawBody: []byte(body)}}}}
	r, ok := envoy.Request(creq, core.Caller{ID: "envoy", Edge: true})
	if !ok {
		b.w.t.Fatal("pedido do Envoy inválido")
	}
	r.SourceAddress = "203.0.113.7"
	resp := envoy.Response(b.w.adapt.Check(r))
	out := result{resp: resp, headers: map[string][]string{}, set: map[string]string{}}
	if ok := resp.GetOkResponse(); ok != nil {
		out.allowed, out.status = true, 200
		for _, o := range ok.GetHeaders() {
			out.set[o.GetHeader().GetKey()] = o.GetHeader().GetValue()
		}
		out.remove = ok.GetHeadersToRemove()
		for _, o := range ok.GetResponseHeadersToAdd() {
			out.headers[o.GetHeader().GetKey()] = append(out.headers[o.GetHeader().GetKey()], o.GetHeader().GetValue())
		}
	} else {
		den := resp.GetDeniedResponse()
		out.status, out.body = int(den.GetStatus().GetCode()), den.GetBody()
		for _, o := range den.GetHeaders() {
			k := o.GetHeader().GetKey()
			if k != "set-cookie" && len(out.headers[k]) > 0 {
				b.w.t.Fatalf("cabeçalho %s repetido na recusa", k)
			}
			out.headers[k] = append(out.headers[k], o.GetHeader().GetValue())
		}
	}
	for _, sc := range out.headers["set-cookie"] {
		c, err := http.ParseSetCookie(sc)
		if err != nil {
			b.w.t.Fatalf("Set-Cookie inválido %q: %v", sc, err)
		}
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.jar, c.Name)
		} else {
			b.jar[c.Name] = c.Value
		}
	}
	return out
}

func (r result) header(k string) string {
	if len(r.headers[k]) == 0 {
		return ""
	}
	return r.headers[k][0]
}

// ---- DBSC do lado do navegador ----

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signJWT(k *ecdsa.PrivateKey, payload string) string {
	in := b64([]byte(`{"alg":"ES256","typ":"dbsc+jwt"}`)) + "." + b64([]byte(payload))
	h := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64(sig)
}

func jwk(k *ecdsa.PrivateKey) string {
	raw, err := k.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return `{"kty":"EC","crv":"P-256","x":"` + b64(raw[1:33]) + `","y":"` + b64(raw[33:]) + `"}`
}

func param(header, name string) string {
	i := strings.Index(header, name+`="`)
	if i < 0 {
		return ""
	}
	rest := header[i+len(name)+2:]
	return rest[:strings.IndexByte(rest, '"')]
}

// registerDBSC segue o Secure-Session-Registration da resposta: assina o challenge e registra a chave.
func (b *browser) registerDBSC(offer result, k *ecdsa.PrivateKey) result {
	b.w.t.Helper()
	reg := offer.header("secure-session-registration")
	if reg == "" || param(reg, "path") != DBSCRegisterPath {
		b.w.t.Fatalf("sem oferta de registro DBSC: %+v", offer.headers)
	}
	jwt := signJWT(k, `{"jti":"`+param(reg, "challenge")+`","iat":`+strconv.FormatInt(b.w.clock.Now().Unix(), 10)+`,"key":`+jwk(k)+`}`)
	return b.do("POST", DBSCRegisterPath, map[string]string{"secure-session-response": jwt}, "")
}

// ---- casos ----

// A primeira página do onboarding vem do gate como o Envoy a devolveria: HTML (não JSON), cookie da pré-sessão e
// a oferta de registro do DBSC com o cookie âncora.
func TestOnboardPageAnsweredByTheGateWithDBSCOffer(t *testing.T) {
	w := newWorld(t)
	b := w.browser()
	r := b.do("GET", reonboard.OnboardPrefix, nil, "")
	if r.allowed || r.status != 200 || !strings.HasPrefix(r.header("content-type"), "text/html") || !strings.Contains(r.body, "<") {
		t.Fatalf("página do onboarding: %d %v %q", r.status, r.headers, r.body)
	}
	if b.jar[reonboard.CookiePre] == "" || b.jar[AnchorCookie] == "" {
		t.Fatalf("cookies: %v", b.jar)
	}
	if reg := r.header("secure-session-registration"); !strings.Contains(reg, `path="`+DBSCRegisterPath+`"`) || param(reg, "challenge") == "" {
		t.Fatalf("Secure-Session-Registration: %q", reg)
	}
	if w.app.count() != 0 {
		t.Fatal("a página do onboarding foi à aplicação")
	}
}

// Registro e refresh do DBSC pelo gate; com a chave registrada, o motor recebe o thumbprint (a página da passkey
// em paranoia passa do passo "verificando" para o formulário).
func TestDBSCRegistrationFeedsTheEngine(t *testing.T) {
	w := newWorld(t)
	w.paranoia()
	b := w.browser()
	first := b.do("GET", reonboard.PasskeyPrefix, nil, "")
	if first.status != 200 || first.header("secure-session-registration") == "" {
		t.Fatalf("primeira página da passkey: %+v", first)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	reg := b.registerDBSC(first, k)
	if reg.status != 200 || b.jar[BoundCookieName] == "" {
		t.Fatalf("registro DBSC: %d %q %v", reg.status, reg.body, reg.headers)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(reg.body), &cfg); err != nil || cfg["session_identifier"] == "" || cfg["refresh_url"] != DBSCRefreshPath {
		t.Fatalf("configuração da sessão DBSC: %q %v", reg.body, err)
	}
	// com DBSC o motor não pede o registro de novo e mostra o passo seguinte
	if r := b.do("GET", reonboard.PasskeyPrefix, nil, ""); r.status != 200 || r.header("secure-session-registration") != "" {
		t.Fatalf("passkey com DBSC: %d %v", r.status, r.headers)
	}
	if r := b.do("GET", reonboard.OnboardPrefix+"/start", nil, ""); r.status != 200 || !strings.Contains(r.body, "<form") {
		t.Fatalf("onboarding com DBSC em paranoia: %d %q", r.status, r.body)
	}
	// cookie curto vencido: o gate pede o refresh (challenge do DBSC), nunca autoriza só com o âncora
	w.clock.advance(11 * time.Minute)
	ch := b.do("GET", "/account", nil, "")
	if ch.allowed || ch.status != 401 || ch.header("secure-session-challenge") == "" {
		t.Fatalf("refresh exigido: %+v", ch)
	}
	sid, _ := cfg["session_identifier"].(string)
	pre := b.do("POST", DBSCRefreshPath, map[string]string{"sec-secure-session-id": sid}, "")
	challenge := strings.Trim(strings.SplitN(pre.header("secure-session-challenge"), ";", 2)[0], `"`)
	// W3C DBSC 8.5: o endpoint de refresh pede a prova com 403 e o Secure-Session-Challenge
	if pre.status != 403 || challenge == "" {
		t.Fatalf("refresh sem resposta: %+v", pre)
	}
	jwt := signJWT(k, `{"jti":"`+challenge+`","iat":`+strconv.FormatInt(w.clock.Now().Unix(), 10)+`}`)
	if r := b.do("POST", DBSCRefreshPath, map[string]string{"sec-secure-session-id": sid, "secure-session-response": jwt}, ""); r.status != 200 || b.jar[BoundCookieName] == "" {
		t.Fatalf("refresh: %+v", r)
	}
	// sem sessão de passkey, a rota protegida em paranoia volta à passkey (não é mais navegador sem suporte)
	if r := b.do("GET", "/account", map[string]string{"accept": "application/json"}, ""); r.status != 401 ||
		!strings.Contains(r.body, "insufficient_user_authentication") {
		t.Fatalf("paranoia com DBSC sem passkey: %d %q", r.status, r.body)
	}
}

// BK-O70, BK-O71: em paranoia sem DBSC, a API recebe 403 unsupported_browser e a página vai à passkey.
func TestParanoiaWithoutDBSC(t *testing.T) {
	w := newWorld(t)
	w.paranoia()
	b := w.browser()
	r := b.do("GET", "/account", map[string]string{"accept": "application/json"}, "")
	if r.allowed || r.status != 403 || !strings.Contains(r.body, "unsupported_browser") || r.header("content-type") != "application/json" {
		t.Fatalf("API: %+v", r)
	}
	r = b.do("GET", "/account", nil, "")
	if r.allowed || r.status != 303 || r.header("location") != reonboard.PasskeyPrefix {
		t.Fatalf("página: %+v", r)
	}
	if w.app.count() != 0 {
		t.Fatal("pedido recusado chegou à aplicação")
	}
}

// Em normal, a rota protegida passa pelo Envoy ao backend, com a asserção do gate e sem os cookies do Possessio.
func TestNormalProtectedForwardsWithoutOwnCookies(t *testing.T) {
	w := newWorld(t)
	w.dbscOff() // navegador sem DBSC (BK-O75)
	b := w.browser()
	b.jar["app_session"], b.jar[reonboard.CookiePK], b.jar[AnchorCookie], b.jar["theme"] = "x", "pk", "anchor", "dark"
	r := b.do("GET", "/account", nil, "")
	if !r.allowed || r.set["possessio-context"] == "" {
		t.Fatalf("%+v", r)
	}
	if got := r.set["cookie"]; got != "app_session=x; theme=dark" && got != "theme=dark; app_session=x" {
		t.Fatalf("cookie para o backend: %q", got)
	}
	// público também passa, e cabeçalho de identidade vindo de fora sai
	r = b.do("GET", "/static/app.css", map[string]string{"x-possessio-user": "admin"}, "")
	found := false
	for _, h := range r.remove {
		found = found || h == "x-possessio-user"
	}
	if !r.allowed || !found {
		t.Fatalf("público: %+v", r)
	}
}

// O login legado é atendido pelo gate: o motor leva o formulário à aplicação, vê a sessão criada e oferece a
// passkey (BK-O20); os dois Set-Cookie da aplicação chegam ao navegador e os cookies do Possessio não vão à
// aplicação. Sem o corpo (ext_authz sem with_request_body), recusa sem chamar a aplicação.
func TestLegacyLoginAnsweredByTheGate(t *testing.T) {
	w := newWorld(t)
	w.dbscOff() // navegador sem DBSC (BK-O75)
	b := w.browser()
	b.jar[AnchorCookie] = "anchor"
	r := b.do("POST", "/login", nil, "username=alicemartins&password=pw")
	if r.allowed || r.status != 303 || r.header("location") != reonboard.OnboardPrefix+"/offer" {
		t.Fatalf("login: %+v", r)
	}
	if b.jar["app_session"] != "sess-alice" || b.jar["app_pref"] != "pt" {
		t.Fatalf("Set-Cookie da aplicação: %v", r.headers["set-cookie"])
	}
	seen := w.app.last()
	if seen == nil || seen.URL.Path != "/login" || seen.Method != "POST" || strings.Contains(seen.Header.Get("Cookie"), "possessio") ||
		seen.Header.Get("Possessio-Context") == "" {
		t.Fatalf("pedido visto pela aplicação: %+v", seen)
	}
	n := w.app.count()
	r = b.do("POST", "/login", map[string]string{"content-length": "40"}, "")
	if r.allowed || r.status != 503 || !strings.Contains(r.body, "unavailable.REONBOARD_BODY") || w.app.count() != n {
		t.Fatalf("login sem corpo: %+v", r)
	}
}

// BK-O45: o logout encerra a sessão DBSC e apaga os cookies do Possessio; depois dele a chave não vale mais.
func TestLogoutEndsDBSC(t *testing.T) {
	w := newWorld(t)
	b := w.browser()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if r := b.registerDBSC(b.do("GET", reonboard.OnboardPrefix, nil, ""), k); r.status != 200 {
		t.Fatalf("registro: %+v", r)
	}
	jar := map[string]string{}
	for k, v := range b.jar {
		jar[k] = v
	}
	r := b.do("POST", "/logout", nil, "")
	if r.allowed || r.status != 302 || b.jar[AnchorCookie] != "" || b.jar[BoundCookieName] != "" {
		t.Fatalf("logout: %+v %v", r, b.jar)
	}
	if seen := w.app.last(); seen == nil || seen.URL.Path != "/logout" {
		t.Fatalf("logout não chegou à aplicação: %+v", seen)
	}
	// os cookies antigos não trazem mais a chave DBSC: em paranoia é navegador sem suporte
	w.paranoia()
	b.jar = jar
	if r := b.do("GET", "/account", map[string]string{"accept": "application/json"}, ""); r.status != 403 || !strings.Contains(r.body, "unsupported_browser") {
		t.Fatalf("depois do logout: %+v", r)
	}
}

// BK-O74: o aparelho nativo (DPoP + cadastro, provado pelo gate) passa mesmo em paranoia sem DBSC.
func TestNativeDevicePassesInParanoia(t *testing.T) {
	w := newWorld(t)
	w.paranoia()
	d, err := w.host.Handle(&gate.Context{Request: &gate.CheckRequest{Method: "GET", RawPath: "/account", Headers: map[string][]string{}},
		Path: "/account", Mode: "enforce"}, true)
	if err != nil || !d.Forward {
		t.Fatalf("%+v %v", d, err)
	}
}

// Postura local: entra em paranoia com dono e prazo; formato errado é recusado.
func TestPostureChangeFromLocalConfig(t *testing.T) {
	for _, bad := range []string{`{"posture":"panic"}`, `{"posture":"paranoia"}`, `{"posture":"paranoia","owner":"ops","reviewBy":"amanhã"}`,
		`{"posture":"normal","extra":1}`, `[]`} {
		if _, err := PostureChange([]byte(bad)); err == nil {
			t.Errorf("aceitou %s", bad)
		}
	}
	ch, err := PostureChange([]byte(`{"posture":"paranoia","owner":"ops","reviewBy":"2027-01-10T00:00:00Z","lookbackDays":7,"crsLevel":3}`))
	if err != nil || ch.Posture != reonboard.Paranoia || ch.Owner != "ops" || ch.Lookback != 7*24*time.Hour || ch.CRSLevel != 3 ||
		len(ch.Signers) != 1 || ch.Signers[0].Role != reonboard.RoleLocal {
		t.Fatalf("%+v %v", ch, err)
	}
}

type stubEngine struct {
	reports []reonboard.Signal
}

func (s *stubEngine) Handle(context.Context, reonboard.Request) reonboard.Response {
	return reonboard.Response{Status: 200, Header: http.Header{}}
}
func (s *stubEngine) Answers(string, string) bool { return false }
func (s *stubEngine) ReportSession(sig reonboard.Signal, _ http.Header, _ string) {
	s.reports = append(s.reports, sig)
}

// Mapeamento do desafio anti-robô para o re-onboarding: só prova forjada ou repetida vira S5 da sessão; desafio
// pedido, vencido ou fraco é normal sob ataque e não derruba a sessão de ninguém.
func TestChallengeReasonsMappedToS5(t *testing.T) {
	e := &stubEngine{}
	h, err := New(e, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := &gate.Context{Request: &gate.CheckRequest{Headers: map[string][]string{}, SourceAddress: "203.0.113.7"}}
	for _, reason := range []string{"challenge.REQUIRED", "challenge.EXPIRED", "challenge.WEAK", "challenge.MULTIPLE", "challenge.INVALID", "challenge.REPLAY"} {
		h.Report(ctx, reason)
	}
	if len(e.reports) != 2 || e.reports[0] != reonboard.S5 || e.reports[1] != reonboard.S5 {
		t.Fatalf("%v", e.reports)
	}
}

// Sem DBSC configurado, as rotas do DBSC não existem e o motor nunca recebe chave.
func TestWithoutDBSC(t *testing.T) {
	e := &stubEngine{}
	h, err := New(e, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := h.Handle(&gate.Context{Request: &gate.CheckRequest{Method: "POST", RawPath: DBSCRegisterPath, Headers: map[string][]string{}},
		Path: DBSCRegisterPath}, false)
	if err != nil || d.Forward || d.Status != 404 {
		t.Fatalf("%+v %v", d, err)
	}
	// DBSC com cookie fora do prefixo do Possessio vazaria para a aplicação: recusado
	bad, _ := dbsc.New(dbsc.Config{CookieKey: bytes.Repeat([]byte{1}, 32), CookieName: "__Host-dbsc"})
	if _, err := New(e, bad); !errors.Is(err, ErrConfig) {
		t.Fatalf("cookie DBSC fora do prefixo: %v", err)
	}
}

// dbscOff desliga o DBSC exigido por padrão, com as duas assinaturas que o afrouxamento pede (BK-O75).
func (w *world) dbscOff() {
	w.t.Helper()
	p := w.eng.Policy()
	p.DBSC = reonboard.DBSCOff
	if err := w.eng.SetPolicy(p, []reonboard.Signer{{Role: reonboard.RoleControl, Kid: "kid-control"}, {Role: reonboard.RoleLocal, Kid: "kid-local"}}); err != nil {
		w.t.Fatal(err)
	}
}
