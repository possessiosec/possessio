// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/reonboard/webauthn"
)

// Request é uma requisição já passada pelo DBSC (S-0009) e pela prova de aparelho do gate.
type Request struct {
	Method, Path, RawQuery string
	Header                 http.Header
	Body                   []byte
	DBSC                   string // thumbprint da chave DBSC verificada nesta requisição; "" sem DBSC
	Device                 bool   // aparelho nativo cadastrado, provado por DPoP (BK-O74)
	DeviceKey              string // com Device, "dpop:"+thumbprint da chave DPoP provada (BK-O59)
	Source                 string // endereço do cliente
	Mode                   Mode   // modo configurado da rota; "" = enforce
	// HostForwards: quem hospeda encaminha o pedido à aplicação (o gate no ext_authz). Nas rotas protegidas e
	// públicas o motor só decide e devolve Deferred, sem chamar o Upstream; login, logout e as rotas próprias
	// (Answers) continuam indo ao Upstream, porque o motor precisa da resposta da aplicação.
	HostForwards bool
}

// Response é a resposta ao navegador. RegisterDBSC pede ao host o cabeçalho de registro do DBSC;
// EndDBSC pede o fim da sessão DBSC (BK-O45).
type Response struct {
	Status       int
	Header       http.Header
	Body         []byte
	Forwarded    bool
	RegisterDBSC bool
	EndDBSC      bool
	// Deferred: com HostForwards, o motor decidiu encaminhar e o host encaminha o pedido (sem os cookies do
	// Possessio, StripOwnCookies); Status, Body e Header vêm vazios.
	Deferred bool
	// Divert: o aparelho vai para a zona de engano (BK-O64). O host com zona responde com ela, usando DivertID como a
	// sessão da zona; sem zona, responde com Status, Header e Body, a recusa de sempre. Nunca encaminha.
	Divert       bool
	DivertID     string
	DivertSignal Signal
}

// Upstream é a aplicação legada.
type Upstream interface {
	Do(ctx context.Context, r Request) (Response, error)
}

// DirEntry é o que o diretório de contas da aplicação devolve (BK-O22, BK-O23, BK-O24).
type DirEntry struct {
	Email, PreviousEmail string
	ChangedAt            time.Time // zero = desconhecido
	Disabled, HighValue  bool
}

// Directory é o adaptador somente leitura do diretório de contas.
type Directory interface {
	Lookup(ctx context.Context, login string) (DirEntry, bool, error)
}

// Message é uma mensagem para o relay. Kind: code ou notice.
type Message struct{ To, Subject, Text, Lang, Kind string }

// Relay envia mensagens pelo relay escolhido pelo administrador (BK-O32).
type Relay interface {
	Send(ctx context.Context, m Message) error
}

// Clock é o relógio; Sleep segura a resposta uniforme até o atraso mínimo (BK-O26).
type Clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration)
}

// Signal é um sinal de suspeita (BK-O60).
type Signal string

// Sinais.
const (
	S1 Signal = "S1"
	S2 Signal = "S2"
	S3 Signal = "S3"
	S4 Signal = "S4"
	S5 Signal = "S5"
	S6 Signal = "S6"
	S7 Signal = "S7"
	S8 Signal = "S8"
)

// Event vai ao SIEM só com pseudônimos e origem truncada (BK-O63).
type Event struct {
	Signal Signal
	Acct   string
	Cred   string
	Source string
	At     time.Time
}

// Sink recebe sinais, auditoria e alarmes.
type Sink interface {
	Signal(Event)
	Audit(kind string, fields map[string]string)
	Alarm(name string)
}

// Config é a configuração do re-onboarding de uma aplicação protegida.
type Config struct {
	AppName         string
	OfficialAddress string // endereço oficial, escrito como texto nas mensagens
	RPID            string
	Origins         []string
	LoginPath       string // rota POST de login da aplicação
	LogoutPath      string // rota de logout da aplicação ("" = sem)
	SessionCookie   string // cookie de sessão da aplicação
	LoginField      LoginField
	PublicPaths     []string
	PseudonymKey    []byte // ≥ 32 bytes, do KMS
	CodeKey         []byte // ≥ 32 bytes, do KMS
	MinDelay        time.Duration
	Lang            string
	Policy          Policy
	NoEarly         bool // sem oferta de passkey em normal (BK-O20)
	Country         func(source string) string
	// PasswordField é o nome do campo de senha no login da aplicação ("" = password): a página do Possessio pede
	// login e senha com os nomes que a aplicação espera e leva o formulário a ela sem mudar nada.
	PasswordField string
	// LoginPoints são outros pontos de login da aplicação (API, outro formulário), além do LoginPath: em cada um o
	// login é cruzado com a passkey como no principal.
	LoginPoints []LoginPoint
	// UnknownLogin decide o pedido com senha num caminho não declarado: "" (auto: só registra em normal, cruza ou
	// recusa em paranoia e com o aparelho preso), monitor (só registra), enforce (cruza ou recusa sempre) ou off.
	UnknownLogin string
	// Brand é a marca das páginas (cor e logo da aplicação).
	Brand Brand
	// Enroll decide o que basta para criar a passkey: email (padrão: login e senha da aplicação + código enviado ao
	// e-mail do diretório) ou password (login e senha da aplicação bastam; a passkey é a segunda camada sobre o
	// login legado). Em paranoia vale sempre email: a postura parte de senhas roubadas.
	Enroll string
}

// Deps são os adaptadores.
type Deps struct {
	Upstream  Upstream
	Directory Directory
	Relay     Relay
	Store     Store
	Clock     Clock
	Sink      Sink
	Rand      io.Reader
}

// Nomes de cookie e caminhos próprios.
const (
	CookiePK      = "__Host-pk"
	CookiePre     = "__Host-possessio-pre"
	OnboardPrefix = "/.possessio/onboard"
	PasskeyPrefix = "/.possessio/passkey"
)

// Prazos.
const (
	pkIdleDBSC, pkAbsDBSC = 30 * time.Minute, 12 * time.Hour
	pkIdleBare, pkAbsBare = 15 * time.Minute, 8 * time.Hour
	preLifetime           = 15 * time.Minute
	offerEvery            = 7 * 24 * time.Hour
	maxBody               = 64 << 10
)

// Engine decide o re-onboarding de uma aplicação.
type Engine struct {
	cfg    Config
	d      Deps
	rp     webauthn.Config
	public PathSet
	codes  *Codes
	limits *Limiter

	mu       sync.Mutex
	posture  PostureState
	policy   Policy
	pre      map[string]*preSession
	pk       map[string]*pkSession
	links    map[string]*appLink // hash do cookie da aplicação
	bound    map[string]bool     // cookies da aplicação já presos (anti-downgrade, BK-O46)
	accts    map[string]*acctState
	offers   map[string]time.Time
	early    map[string]*earlyOffer
	recovery map[string]*recoveryCode
	metrics  map[string]int
	delivery []string
	diverted map[string]*diversion // dbsc:… e pk:… → desvio para o engano (BK-O64)
	// pontos de autenticação vistos (declarados e achados), para o administrador e a console
	authPoints   map[string]*AuthPoint
	authOverflow int
}

type preSession struct {
	id, dbsc   string
	created    time.Time
	stage      string // "", code_sent, code_ok
	next       string // endereço de volta depois da criação (oferta antecipada)
	acct       string
	login      string // canônico, só em memória enquanto o onboarding dura
	entry      DirEntry
	found      bool
	challenge  []byte
	userHandle []byte
	quarantine bool
	byPassword bool // login provado só pela senha da aplicação (Enroll=password, BK-O95)
	// verificação depois de uma asserção que pediu código (BK-O14, S1, S7, BK-O61)
	verifyCred string
	verifyAcct string
	verifyFlag webauthn.Flags
	verifyCnt  uint32
	verifyKind string
}

type pkSession struct {
	id, cred, acct, dbsc string
	native               string // "dpop:"+jkt da sessão aberta por um app nativo
	newDevice            bool   // aparelho associado agora a uma passkey antiga: avisar no primeiro login
	created, lastSeen    time.Time
	failed               int
	apps                 map[string]bool
	linkPending          string // acct com aresta pendente aguardando código
	linkLogin            string
}

type appLink struct{ pk, cred, acct string }

type acctState struct {
	needCode    bool
	lastSignal  time.Time
	rechallenge []time.Time
}

type earlyOffer struct {
	acct, login, next string
	expires           time.Time
}

type recoveryCode struct {
	acct, login string
	expires     time.Time
}

// ErrConfig marca configuração inválida.
var ErrConfig = errors.New("reonboard: configuração inválida")

// New valida a configuração e monta o motor.
func New(cfg Config, d Deps) (*Engine, error) {
	if cfg.AppName == "" || cfg.OfficialAddress == "" || cfg.LoginPath == "" || cfg.SessionCookie == "" ||
		cfg.LoginField.Name == "" || len(cfg.PseudonymKey) < 32 || len(cfg.CodeKey) < 32 ||
		d.Upstream == nil || d.Store == nil || d.Clock == nil || d.Sink == nil || (cfg.Enroll != EnrollEmail && cfg.Enroll != EnrollPassword && cfg.Enroll != "") {
		return nil, ErrConfig
	}
	if d.Directory == nil || d.Relay == nil {
		// só no cadastro por senha o diretório e o relay podem faltar: sem eles não há código nem aviso por e-mail
		if cfg.Enroll != EnrollPassword {
			return nil, ErrConfig
		}
		if d.Directory == nil {
			d.Directory = noDirectory{}
		}
		if d.Relay == nil {
			d.Relay = noRelay{}
		}
	}
	if strings.Contains(cfg.OfficialAddress, "://") || !cleanPath(cfg.LoginPath) || (cfg.LogoutPath != "" && !cleanPath(cfg.LogoutPath)) {
		return nil, ErrConfig
	}
	if !cfg.LoginField.validFormat() || !cfg.Brand.valid() || !validUnknownLogin(cfg.UnknownLogin) ||
		(cfg.PasswordField != "" && !fieldName(cfg.PasswordField)) || !fieldName(cfg.LoginField.Name) {
		return nil, ErrConfig
	}
	seen := map[string]bool{cfg.LoginPath: true}
	for _, lp := range cfg.LoginPoints {
		if !cleanPath(lp.Path) || seen[lp.Path] || !fieldName(lp.Field.Name) || !lp.Field.validFormat() || lp.Path == cfg.LogoutPath {
			return nil, ErrConfig
		}
		seen[lp.Path] = true
	}
	ps, err := NewPathSet(cfg.PublicPaths)
	if err != nil {
		return nil, err
	}
	if cfg.MinDelay <= 0 {
		cfg.MinDelay = time.Second
	}
	if cfg.Policy.Kind == "" {
		cfg.Policy = DefaultPolicy()
	}
	if !cfg.Policy.Valid() {
		return nil, ErrConfig
	}
	if cfg.Country == nil {
		cfg.Country = func(string) string { return "?" }
	}
	if d.Rand == nil {
		d.Rand = rand.Reader
	}
	rp := webauthn.Config{RPID: cfg.RPID, Origins: cfg.Origins}
	if rp.RPID == "" || len(rp.Origins) == 0 {
		return nil, ErrConfig
	}
	return &Engine{cfg: cfg, d: d, rp: rp, public: ps, codes: NewCodes(cfg.CodeKey, d.Clock.Now, d.Rand), limits: NewLimiter(),
		posture: PostureState{Posture: Normal}, policy: cfg.Policy, pre: map[string]*preSession{}, pk: map[string]*pkSession{},
		links: map[string]*appLink{}, bound: map[string]bool{}, accts: map[string]*acctState{}, offers: map[string]time.Time{},
		early: map[string]*earlyOffer{}, recovery: map[string]*recoveryCode{}, metrics: map[string]int{},
		diverted: map[string]*diversion{}, authPoints: map[string]*AuthPoint{}}, nil
}

// SetPosture aplica a postura de um bundle verificado (BK-O10, BK-O11).
func (e *Engine) SetPosture(ch PostureChange) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.d.Clock.Now()
	next, err := ApplyPosture(e.posture, ch, now)
	if err != nil {
		e.d.Sink.Audit("posture_refused", map[string]string{"to": string(ch.Posture), "reason": err.Error()})
		return err
	}
	if !e.posture.Paranoid() && next.Paranoid() {
		// BK-O14: sessão legada que não está presa a uma sessão de passkey deixa de valer.
		for h := range e.links {
			if _, ok := e.pk[e.links[h].pk]; !ok {
				delete(e.links, h)
			}
		}
	}
	wasLocked := e.locked()
	e.posture = next
	if !wasLocked && e.locked() {
		e.lockSweep() // "estou sob ataque" liga a regra do aparelho quando a política diz under-attack (BK-O58)
	}
	e.d.Sink.Audit("posture", map[string]string{"posture": string(next.posture()), "owner": next.Owner, "signers": signerKids(ch.Signers),
		"device_lock": map[bool]string{true: "on", false: "off"}[e.locked()]})
	return nil
}

func signerKids(ss []Signer) string {
	var out []string
	for _, s := range ss {
		out = append(out, s.Role+":"+s.Kid)
	}
	return strings.Join(out, ",")
}

// Posture devolve a postura aplicada.
func (e *Engine) Posture() PostureState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.posture
}

// Alarms devolve os alarmes atuais (BK-O15).
func (e *Engine) Alarms() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.posture.Alarms(e.d.Clock.Now())
}

// SetPolicy troca a política de correlação (BK-O51).
func (e *Engine) SetPolicy(p Policy, signers []Signer) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := CheckPolicyChange(e.policy, p, signers); err != nil {
		e.d.Sink.Audit("policy_refused", map[string]string{"reason": err.Error()})
		return err
	}
	wasLocked := e.locked()
	if e.posture.Paranoid() {
		// BK-O67: liberação criada ou alargada sob ataque vale, mas vira alarme
		prev := map[string]Grant{}
		for _, g := range e.policy.Grants {
			prev[g.ID] = g
		}
		for _, g := range p.Grants {
			if o, ok := prev[g.ID]; !ok || o.wider(g) {
				e.d.Sink.Alarm("grant_under_attack")
				e.d.Sink.Audit("grant_under_attack", map[string]string{"grant": g.ID, "signers": signerKids(signers)})
			}
		}
	}
	e.policy = p
	if !wasLocked && e.locked() {
		e.lockSweep()
	}
	e.d.Sink.Audit("policy", map[string]string{"kind": string(p.Kind), "device_lock": string(p.lock()), "binding": string(p.binding()),
		"grants": itoa(len(p.Grants)), "signers": signerKids(signers)})
	return nil
}

// Metrics devolve os contadores (BK-O93).
func (e *Engine) Metrics() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]int, len(e.metrics))
	for k, v := range e.metrics {
		out[k] = v
	}
	return out
}

// Dump é o estado guardado fora do cadastro (sessões, vínculos, entregas), para o teste OT-33.
func (e *Engine) Dump() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var b strings.Builder
	for _, s := range e.pk {
		b.WriteString("pk " + s.cred + " " + s.acct + "\n")
	}
	for h, l := range e.links {
		b.WriteString("link " + h + " " + l.cred + " " + l.acct + "\n")
	}
	for _, d := range e.delivery {
		b.WriteString("delivery " + d + "\n")
	}
	b.WriteString(e.codes.dump())
	return b.String()
}

func (e *Engine) count(k string) { e.metrics[k]++ }

func (e *Engine) random(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(e.d.Rand, b); err != nil {
		panic("reonboard: sem fonte de aleatoriedade")
	}
	return b
}

func (e *Engine) id() string { return base64.RawURLEncoding.EncodeToString(e.random(24)) }

// cookie devolve o cookie só se vier exatamente uma vez.
func cookie(h http.Header, name string) (string, bool) {
	var vals []string
	for _, line := range h.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && k == name {
				vals = append(vals, v)
			}
		}
	}
	if len(vals) != 1 || vals[0] == "" {
		return "", false
	}
	return vals[0], true
}

// StripOwnCookies tira os cookies do Possessio (__Host-pk e __Host-possessio-*) antes de encaminhar à aplicação.
func StripOwnCookies(h http.Header) http.Header {
	out := h.Clone()
	if out == nil {
		out = http.Header{}
	}
	var kept []string
	for _, line := range h.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			p := strings.TrimSpace(part)
			if p == "" || strings.HasPrefix(p, CookiePK+"=") || strings.HasPrefix(p, "__Host-possessio") {
				continue
			}
			kept = append(kept, p)
		}
	}
	out.Del("Cookie")
	if len(kept) > 0 {
		out.Set("Cookie", strings.Join(kept, "; "))
	}
	return out
}

func setCookie(name, value string, maxAge int) string {
	c := name + "=" + value + "; Path=/; Secure; HttpOnly; SameSite=Lax"
	if maxAge < 0 {
		return name + "=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
	}
	if maxAge > 0 {
		c += "; Max-Age=" + itoa(maxAge)
	}
	return c
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// sessionCookieSet diz se a resposta da aplicação criou a sessão e devolve o valor.
func (e *Engine) sessionCookieSet(r Response) (string, bool) {
	if r.Status >= 400 {
		return "", false
	}
	for _, sc := range r.Header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(sc)
		if err == nil && c.Name == e.cfg.SessionCookie && c.Value != "" && c.MaxAge >= 0 {
			return c.Value, true
		}
	}
	return "", false
}

func wantsJSON(r Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json") && !strings.Contains(r.Header.Get("Accept"), "text/html")
}

func jsonResp(status int, body string) Response {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	return Response{Status: status, Header: h, Body: []byte(body)}
}

func htmlResp(status int, body []byte) Response {
	h := http.Header{}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	return Response{Status: status, Header: h, Body: body}
}

func (e *Engine) lang(r Request) string { return pickLang(r.Header.Get("Accept-Language"), e.cfg.Lang) }

// unsupported é a página de navegador não suportado, servida pelo Possessio em todo caminho sem DBSC (BK-O71,
// BK-O75): diz que o navegador não serve e pede para atualizar ou trocar de navegador, ou usar o aplicativo oficial.
// Sem saída por baixo; o endereço oficial vai como texto, sem link (BK-O31).
func (e *Engine) unsupported(r Request) Response {
	e.count("unsupported_browser")
	if wantsJSON(r) {
		return jsonResp(http.StatusForbidden, `{"error":"unsupported_browser"}`)
	}
	l := e.lang(r)
	fill := strings.NewReplacer("{app}", e.cfg.AppName, "{address}", e.cfg.OfficialAddress)
	return htmlResp(http.StatusForbidden, e.page(l, view{title: fill.Replace(catalog[l].unsupported), lead: fill.Replace(catalog[l].unsupportedHow)}))
}

// needPasskey manda à página da passkey ou responde 401 insufficient_user_authentication (BK-O41, RFC 9470).
func (e *Engine) needPasskey(r Request) Response {
	if wantsJSON(r) {
		resp := jsonResp(http.StatusUnauthorized, `{"error":"insufficient_user_authentication"}`)
		resp.Header.Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication"`)
		return resp
	}
	h := http.Header{}
	h.Set("Location", PasskeyPrefix)
	h.Set("Cache-Control", "no-store")
	rememberNext(r, h)
	return Response{Status: http.StatusSeeOther, Header: h}
}

// Handle decide e, quando cabe, encaminha à aplicação.
func (e *Engine) Handle(ctx context.Context, r Request) Response {
	if len(r.Body) > maxBody {
		return jsonResp(http.StatusRequestEntityTooLarge, `{"error":"too_large"}`)
	}
	if r.Header == nil {
		r.Header = http.Header{}
	}
	if isAsset(r.Path) {
		return e.asset(r) // folha de estilo, tema, script e logo das páginas: estáticos, sem estado
	}
	ownPasskey := r.Path == PasskeyPrefix || strings.HasPrefix(r.Path, PasskeyPrefix+"/")
	if !r.Device && !ownPasskey {
		// BK-O64, BK-O66: o aparelho já desviado só vê a zona de engano, em toda rota menos as da passkey, até o desvio
		// vencer, ser liberado pelo operador ou o dono provar a conta (passkey suspensa + código do e-mail da conta).
		e.mu.Lock()
		if d := e.divertedOf(r); d != nil {
			e.count("divert_hit")
			resp := diverted(d.id, d.sig, e.needPasskey(r))
			e.mu.Unlock()
			return resp
		}
		e.mu.Unlock()
	}
	switch {
	case r.Path == OnboardPrefix || strings.HasPrefix(r.Path, OnboardPrefix+"/"):
		return e.onboard(ctx, r)
	case r.Path == PasskeyPrefix || strings.HasPrefix(r.Path, PasskeyPrefix+"/"):
		return e.passkey(ctx, r)
	}
	e.mu.Lock()
	strict := e.strict()
	e.mu.Unlock()
	public := e.public.Public(r.Path)
	if public {
		return e.forward(ctx, r)
	}
	// ponto de autenticação não declarado: registrado já aqui, mesmo quando a regra do DBSC recusa antes
	cand, isLogin := detectLogin(r)
	isLogin = isLogin && e.cfg.UnknownLogin != UnknownOff && !(r.Method == http.MethodPost && r.Path == e.cfg.LoginPath) &&
		!(e.cfg.LogoutPath != "" && r.Path == e.cfg.LogoutPath)
	if _, declared := e.loginPoint(r.Method, r.Path); isLogin && !declared {
		e.mu.Lock()
		e.noteAuthPointLocked(r.Method, r.Path, cand.format, cand.login, false)
		e.mu.Unlock()
	} else {
		isLogin = false
	}
	// BK-O70, BK-O74, BK-O57: em paranoia, ou com o aparelho preso a uma conta, todo caminho protegido exige DBSC,
	// menos o aparelho nativo. A página vai ao fluxo da passkey, que tenta o registro do DBSC antes de qualquer
	// formulário; a API recebe 403.
	if strict && r.DBSC == "" && !r.Device {
		if wantsJSON(r) {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.unsupported(r)
		}
		return e.needPasskey(r)
	}
	if r.Path == e.cfg.LoginPath && r.Method == http.MethodPost {
		e.noteAuthPoint(r, e.cfg.LoginField, true)
		return e.legacyLogin(ctx, r, e.cfg.LoginField)
	}
	if f, ok := e.loginPoint(r.Method, r.Path); ok {
		e.noteAuthPoint(r, f, true)
		return e.legacyLogin(ctx, r, f)
	}
	if isLogin {
		return e.unknownLogin(ctx, r, cand)
	}
	if e.cfg.LogoutPath != "" && r.Path == e.cfg.LogoutPath {
		return e.legacyLogout(ctx, r)
	}
	return e.protected(ctx, r)
}

// Answers diz se o motor atende o pedido inteiro, indo ele mesmo à aplicação quando precisa: as rotas próprias, o
// POST de login e o logout. O host leva o corpo inteiro nesses pedidos; nos outros, com HostForwards, encaminha.
func (e *Engine) Answers(method, path string) bool {
	switch {
	case path == OnboardPrefix || strings.HasPrefix(path, OnboardPrefix+"/"),
		path == PasskeyPrefix || strings.HasPrefix(path, PasskeyPrefix+"/"), isAsset(path):
		return true
	case path == e.cfg.LoginPath && method == http.MethodPost:
		return true
	}
	if _, ok := e.loginPoint(method, path); ok {
		return true
	}
	return e.cfg.LogoutPath != "" && path == e.cfg.LogoutPath
}

// forward encaminha o pedido protegido ou público; com HostForwards só devolve a decisão (Deferred).
func (e *Engine) forward(ctx context.Context, r Request) Response {
	if r.HostForwards {
		return Response{Header: http.Header{}, Forwarded: true, Deferred: true}
	}
	return e.forwardNow(ctx, r)
}

// forwardNow vai à aplicação e devolve a resposta dela: login e logout, que precisam ver a sessão criada.
func (e *Engine) forwardNow(ctx context.Context, r Request) Response {
	fr := r
	fr.Header = StripOwnCookies(r.Header)
	resp, err := e.d.Upstream.Do(ctx, fr)
	if err != nil {
		return jsonResp(http.StatusBadGateway, `{"error":"upstream"}`)
	}
	if resp.Header == nil {
		resp.Header = http.Header{}
	}
	resp.Forwarded = true
	return resp
}
