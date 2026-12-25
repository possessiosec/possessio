// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"possessiosec.com/possessio/go/bodylimit"
	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/flow"
	"possessiosec.com/possessio/go/internal/lenientjson"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// IdentityHeaders nunca chegam ao backend vindos de fora (BK-X13).
var IdentityHeaders = []string{"possessio-context", "x-possessio-user", "x-possessio-device", "x-possessio-mode", "x-possessio-checks"}

const xfccHeader = "x-forwarded-client-cert" // nome de cabeçalho, não credencial

// wwwProof é o desafio de proof inválido; algs lista os algoritmos que a configuração aceita (S-0064).
func (c *Config) wwwProof() string {
	return `DPoP error="invalid_dpop_proof", algs="` + server.AlgsHeader(c.ProofAlgs) + `"`
}

// wwwInvalidAccess é o desafio de access token inválido (RFC 9449 §7.1).
func (c *Config) wwwInvalidAccess() string {
	return `DPoP error="invalid_token", algs="` + server.AlgsHeader(c.ProofAlgs) + `"`
}

// ErrUnavailable marca dependência fora do ar (Redis, cadastro).
var ErrUnavailable = errors.New("dependência indisponível")

// Registry é o lado de leitura do cadastro.
type Registry interface {
	FindByJKT(jkt string) (*server.DeviceRecord, error)
	HasBoundDevice(sub string) (bool, error)
	Observe(o Observation)
}

// Observation é a observação de vínculo (BK-A33).
type Observation struct {
	At                                        time.Time
	DeviceID, Sub, JKT, X5t, RouteID, Outcome *string
}

// CheckRequest é o pedido traduzido do ext_authz. Nomes de cabeçalho em minúsculas, todos os valores.
type CheckRequest struct {
	RequestID, Method, RawPath, Authority string
	SourceAddress                         string // endereço do par visto pelo Envoy; sujeito do desafio sem proof
	Headers                               map[string][]string
	EdgeCaller                            bool
	Caller                                string // id do chamador, só para o log de decisão
	// Body é o corpo que a borda mandou (ext_authz com with_request_body). BodySeen false quer dizer que o adaptador
	// não viu o corpo inteiro, e quem precisa dele (guard) aplica só cabeçalhos, caminho, query e tamanho declarado.
	Body     []byte
	BodySeen bool
}

// Decision é o veredito.
type Decision struct {
	Forward         bool
	Kind            string // allow, monitor-allow, deny, challenge, respond (o gate respondeu no lugar do backend)
	Status          int
	Reason          string
	Mode            string // modo efetivo da rota
	RouteID         string
	Set             map[string]string
	Remove          []string
	ResponseHeaders map[string]string
	Body            string
	Risk            *challenge.Risk // pontuação do pedido, para os metadados do Envoy (S-0033); nil sem desafio
	// ResponseCookies são os Set-Cookie ao cliente, um por item (o re-onboarding responde com mais de um; num mapa
	// eles se sobrescreveriam). Valem na passagem e na resposta.
	ResponseCookies []string
	// RateKey is the validated device key for Envoy's per-device bucket after the gate (S-0029); empty when nothing
	// was validated. It goes to Envoy as dynamic metadata only, never to the backend.
	RateKey string
	// Flow é o sinal de caminho aprendido em monitor (S-0030); nil sem o sinal ligado ou fora da passagem final.
	Flow *FlowSignal
	// Agent é a assinatura de agente de IA achada no pedido (S-0058); nil com o bloco agents desligado ou sem ela.
	Agent *AgentSignal
}

// Gate é o decisor.
type Gate struct {
	cfg atomic.Pointer[Config]
	// fonte e cabeçalho de certificado de outra fonte já avisados no log (uma vez por par, S-0062)
	srcWarned sync.Map
	stale     atomic.Bool // prazo do último bundle do sync passou (BK-R13)
	clock     server.Clock
	replay    server.ReplayCache
	owners    SessionOwners // dono de cada sessão da aplicação (S-0070)
	key       server.AssertionKey
	fetch     func() (string, error) // Options.JwksFetch; nil = a fonte da configuração
	base      *engines               // motores da configuração de partida (Config sem eng)
	registry  Registry
	observer  *Observer
	audit     DecisionLog
	mods      map[string]ProofModule
	exts      []DecisionExtension
	loosened  atomic.Int64
	certs     *server.ClientCertPolicy // CA de aparelhos; nil = só a forma do certificado (BK-EX13)
	ch        *challenge.Engine        // desafio anti-robô (S-0032); nil = não desafia
	scorer    *challenge.Scorer        // pontuação de risco (S-0033); nil = sem desafio
	browser   BrowserFlow              // rotas "require": "reonboard" (S-0018); nil = sem essas rotas
	flow      *flow.Scorer             // sinal de caminho aprendido (S-0030); nil = sem sinal
	feed      *HistoryFeed             // feed da história do aparelho (S-0043); nil = sem feed
	bsig      BrowserSignature         // assinatura do navegador (S-0046); nil = sem essas rotas
	slow      chan struct{}            // vagas das buscas de token caras (slowLane)
	agents    AgentVerifier            // agentes que assinam os pedidos (S-0058); nil = bloco agents desligado
	rev       RevocationCheck          // sinais SSF/CAEP/RISC (S-0063); nil = sem conferência
}

// RevocationCheck diz se um access token já verificado caiu por sinal do provedor de identidade (S-0063, BK-RV10):
// "" vale; BLOCKED (conta desativada), REVOKED (token anterior ao corte) ou SESSION (sessão revogada). ssf.Receiver
// cumpre. Erro é armazenamento fora do ar, e o gate responde indisponível, nunca "vale" (ST-894).
type RevocationCheck interface {
	Revoked(iss, sub, sid string, iat int64, hasIat bool) (string, error)
}

// SetClientCertPolicy liga a verificação do certificado do aparelho contra a CA de aparelhos (BK-EX12).
func (g *Gate) SetClientCertPolicy(p *server.ClientCertPolicy) { g.certs = p }

// Options são as dependências opcionais do gate.
type Options struct {
	// JwksFetch busca o JWKS do IdP; padrão: token.jwks embutido, ou GET em token.jwksUri.
	JwksFetch func() (string, error)
	// Audit recebe uma linha por decisão (BK-X31, R5). Padrão: nenhum (o cmd liga o JSON em stdout).
	Audit DecisionLog
	// Observer tira a observação de vínculo do caminho da requisição (R4). Padrão: fila de 4096 sobre o cadastro.
	Observer *Observer
	// Modules atendem os requisitos de rota dbsc e step-up (etapa 6 do BK-E21).
	Modules []ProofModule
	// Extensions revêem o veredito depois do núcleo e só podem restringir (guard, deceive).
	Extensions []DecisionExtension
	// Browser atende as rotas "require": "reonboard" (re-onboarding com passkey, go/reonboard/gatehost).
	Browser BrowserFlow
	// FlowModel é o modelo aprovado do sinal de caminho (S-0030). Só tem efeito com flow.mode monitor.
	FlowModel *flow.Model
	// HistoryFeed recebe o caminho normalizado de cada decisão para a história do aparelho (S-0043). nil = sem feed.
	HistoryFeed *HistoryFeed
	// BrowserSignature atende as rotas "require": "browser-sig" e as de re-onboarding com "browserSig" (S-0046).
	BrowserSignature BrowserSignature
	// Agents confere a assinatura dos agentes de IA (S-0058, go/botauth). Obrigatório com o bloco agents ligado.
	Agents AgentVerifier
	// Revocations confere cada access token contra os sinais SSF/CAEP/RISC (S-0063). nil = sem conferência.
	Revocations RevocationCheck
	// SessionOwners guarda o dono de cada sessão da aplicação (S-0070). nil = o próprio cache de replay, se ele
	// também guardar donos (Redis); senão, memória.
	SessionOwners SessionOwners
}

// New monta o gate com as opções padrão.
func New(cfg *Config, clock server.Clock, replay server.ReplayCache, registry Registry, key server.AssertionKey) *Gate {
	return NewWith(cfg, clock, replay, registry, key, Options{})
}

// NewWith monta o gate. Entra em pânico se uma rota exige um módulo que não veio em o.Modules: o gate não sobe
// sem a prova que a configuração pede.
func NewWith(cfg *Config, clock server.Clock, replay server.ReplayCache, registry Registry, key server.AssertionKey, o Options) *Gate {
	obs := o.Observer
	if obs == nil {
		obs = NewObserver(registry, 4096)
	}
	mods := map[string]ProofModule{}
	for _, m := range o.Modules {
		mods[m.Requirement()] = m
	}
	if err := checkModules(cfg, mods); err != nil {
		panic(err)
	}
	if cfg.Flow.Mode == "monitor" && o.FlowModel == nil {
		panic("flow em monitor exige o modelo aprovado, que não foi carregado")
	}
	if requiredModules(cfg)["reonboard"] && o.Browser == nil {
		panic("rota exige o módulo reonboard, que não foi registrado")
	}
	if requiredModules(cfg)["browser-sig"] && o.BrowserSignature == nil {
		panic("rota exige o módulo browser-sig, que não foi registrado")
	}
	if cfg.Agents.Mode != "off" && o.Agents == nil {
		panic("agents ligado exige a conferência de agentes, que não foi registrada")
	}
	if replay == nil {
		// um cache só para a vida do gate: cada recarga monta outro validador, e ele não pode começar sem memória
		replay = server.NewMemoryReplayCache(clock)
	}
	g := &Gate{clock: clock, mods: mods, exts: o.Extensions, browser: o.Browser, bsig: o.BrowserSignature, rev: o.Revocations,
		replay:   replay,
		key:      key,
		fetch:    o.JwksFetch,
		registry: registry,
		observer: obs,
		audit:    o.Audit,
		flow:     newFlowScorer(&cfg.Flow, o.FlowModel),
		feed:     o.HistoryFeed,
		agents:   o.Agents,
		slow:     slowLane(),
	}
	g.owners = o.SessionOwners
	if g.owners == nil {
		if s, ok := replay.(SessionOwners); ok {
			g.owners = s
		} else {
			g.owners = NewMemorySessionOwners(clock)
		}
	}
	g.base = g.engines(cfg, nil)
	g.cfg.Store(cfg)
	return g
}

// WithChallenge liga o desafio anti-robô (S-0032). Sem ele, o gate não desafia.
func (g *Gate) WithChallenge(e *challenge.Engine) *Gate {
	g.ch = e
	if c := g.cfg.Load(); c != nil && c.Challenge != nil {
		g.scorer = challenge.NewScorer(c.Challenge.Score, g.clock)
	}
	return g
}

// risk junta os sinais do pedido; o fingerprint TLS só vale se veio da borda e uma vez só (BK-RS10).
func (g *Gate) risk(e *eval) challenge.Risk {
	if g.scorer == nil {
		return challenge.Risk{}
	}
	one := func(h string) string {
		if v := e.req.Headers[h]; len(v) == 1 {
			return v[0]
		}
		return ""
	}
	sig := challenge.Signals{Subject: e.subject(), RemoteIP: e.req.SourceAddress, UserAgent: one("user-agent"), Behavior: one(challenge.HeaderBehavior)}
	if e.req.EdgeCaller {
		sig.TLSFingerprint = one(challenge.HeaderTLSFingerprint)
	}
	return g.scorer.Score(sig)
}

type eval struct {
	req            *CheckRequest
	cfg            *Config // a configuração vista do começo ao fim da requisição
	remove         []string
	route          *Route
	mode, htu      string
	failure        string
	failureStatus  int
	failureHeaders map[string]string
	unavailable    string
	bound          bool
	boundUnknown   bool
	sigRejected    bool       // a assinatura do token do Authorization não confere, de vez: o sub dele não vai ao cadastro
	bodyBlock      bool       // corpo não inspecionado em rota de token, em monitor/off: recusa no fim
	bodyRefuse     bool       // gate.refuseUnseenBody: corpo não visto inteiro recusa até o pedido conforme
	stray          strayToken // token achado fora do Authorization
	proof          *server.ValidatedProof
	scheme, token  *string
	claims         map[string]any
	unverifiedCnf  map[string]any
	x5t            *string
	certChecked    bool
	device         *server.DeviceRecord
	amr            []string
	challenge      bool
	path           string  // caminho normalizado, sem a query
	sigExempt      bool    // bilhete do navegador assinado dispensa o desafio (BK-BS52)
	profile        string  // perfil de conformidade do caminho (S-0063); vazio fora dele
	finding        Finding // what an extension found against a contract
	interaction    string  // x-fapi-interaction-id devolvido (S-0063)
}

func (e *eval) fail(reason string, status int, h map[string]string) {
	if e.failure == "" {
		e.failure, e.failureStatus, e.failureHeaders = reason, status, h
	}
}

// searchTokens varre caminho, cabeçalhos e corpo com um saldo só. busy: a busca é cara e a fila das caras não andou.
func (g *Gate) searchTokens(req *CheckRequest, limit int) (st strayToken, unread, busy bool) {
	work := newWorkBudgetFor(min(len(req.Body), limit))
	work.slow = g.slow
	defer work.leave()
	st = strayTokensIn(req.RawPath, req.Headers, work)
	// O corpo que chegou (inteiro ou parcial) é varrido sempre: a parte vista já pode trazer o token.
	if len(req.Body) > 0 {
		var bd strayToken
		bd, unread = strayBodyIn(req.Body, req.Headers, work)
		st.merge(bd)
	}
	return st, unread, work.busy
}

// bodyAbove diz se o corpo passa de limit: o que chegou, ou o content-length declarado. Um content-length ilegível fica
// para as outras regras do corpo.
func bodyAbove(req *CheckRequest, limit int) bool {
	if len(req.Body) > limit {
		return true
	}
	for _, v := range req.Headers["content-length"] {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > int64(limit) {
			return true
		}
	}
	return false
}

func (e *eval) down(reason string) {
	if e.unavailable == "" {
		e.unavailable = reason
	}
}

func (e *eval) sub() *string {
	if e.claims != nil {
		if s, ok := e.claims["sub"].(string); ok {
			return &s
		}
	}
	return nil
}

// subject é a quem o desafio e o passe ficam vinculados: a chave DPoP, senão o endereço.
func (e *eval) subject() string {
	switch {
	case e.proof != nil:
		return "jkt:" + e.proof.JKT
	case e.req.SourceAddress != "":
		return "ip:" + e.req.SourceAddress
	}
	return "anon"
}

func www(v string) map[string]string { return map[string]string{"www-authenticate": v} }

// Check decide; nunca entra em pânico para fora: falha interna é 503 unavailable.INTERNAL.
func (g *Gate) Check(req *CheckRequest) (d Decision) {
	if req != nil {
		r := *req
		r.Headers = lowerHeaders(req.Headers)
		req = &r
	}
	e := &eval{req: req, cfg: g.cfg.Load()}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("falha interna do gate, recusando com 503: %v", r)
			d = g.unavailable(e, "unavailable.INTERNAL")
		}
		// agente assinado (S-0058): marca a decisão e, em enforce, recusa nas rotas listadas; nunca solta
		d = g.observeAgent(e, d)
		// sinal de caminho: só na passagem final, depois do desafio e das extensões, e antes do log de decisão
		if d.Forward && (d.Kind == "allow" || d.Kind == "monitor-allow") {
			d.Flow = g.observeFlow(e)
		}
		d = conformanceExit(e, d)
		g.record(e, d)
	}()
	return g.appSession(e, g.decide(e))
}

// BodyLimit é o maior corpo da rota que o pedido escolhe (BK-UL01), para o adaptador saber se o corpo que a borda
// mandou é o inteiro: a borda corta no limite da aplicação. Caminho ambíguo ou gate sem configuração: o padrão.
func (g *Gate) BodyLimit(authority, rawPath, method string) int {
	c := g.cfg.Load()
	path, ok := NormalizePath(rawPath)
	if c == nil || !ok {
		return bodylimit.Default
	}
	return c.RouteForHost(authority, path, strings.ToUpper(method)).Limit()
}

func (g *Gate) decide(e *eval) Decision {
	req := e.req
	g.identityHeaders(e)
	path, ok := NormalizePath(req.RawPath)
	if !ok {
		return g.deny(e, "route.PATH_AMBIGUOUS", 403, nil)
	}
	method := strings.ToUpper(req.Method)
	e.route = e.cfg.RouteForHost(req.Authority, path, method)
	// Method override (X-HTTP-Method-Override, _method): Rails, Laravel, Spring e Express executam o método pedido
	// ali. Se ele cair em outra rota, não se sabe qual regra vale: recusa em qualquer modo.
	overrides, ambiguous := methodOverrides(req)
	if ambiguous {
		e.mode = e.route.effective(g.clock())
		return g.deny(e, "route.METHOD_OVERRIDE", 400, nil)
	}
	for _, m := range overrides {
		if other := e.cfg.RouteForHost(req.Authority, path, strings.ToUpper(m)); other.ID != e.route.ID {
			e.mode = e.route.effective(g.clock())
			return g.deny(e, "route.METHOD_OVERRIDE", 400, nil)
		}
	}
	e.mode = e.route.effective(g.clock())
	e.htu = e.route.Origin + path
	e.path = path
	// S-0046: os caminhos próprios da assinatura do navegador (scripts, partida, registro da chave) são servidos pelo
	// gate em qualquer rota, antes do núcleo: o navegador sem chave ainda não tem como provar nada.
	if g.bsig != nil && strings.HasPrefix(path, BrowserSigPrefix) {
		d, _ := g.browserSig(e, Decision{Forward: true, Kind: "allow", Status: 200, Mode: e.mode, RouteID: e.route.ID, Remove: e.remove})
		if d.Forward { // o módulo nunca repassa os caminhos próprios ao backend
			d = g.deny(e, "bsig.NOT_FOUND", 404, nil)
		}
		return d
	}
	// S-0063: caminho de um perfil de conformidade (FAPI 2.0, FAPI-BR) é sempre enforce, com rota que cumpre a ligação
	// obrigatória do token e o x-fapi-interaction-id conferido.
	if e.cfg.Conformance.Covers(e.cfg.origins, e.req.Authority, path) {
		if d, refused := g.conformanceEntry(e); refused {
			return d
		}
	}
	// BK-R13: passou o prazo do último bundle válido do sync; enforce falha fechado, monitor e off seguem
	if e.mode == "enforce" && g.stale.Load() {
		return g.unavailable(e, "unavailable.POLICY_STALE")
	}
	require := e.route.Require
	proofState, proofReason := proofInput(req.Headers["dpop"])
	if proofState == credentialInvalid {
		return g.deny(e, proofReason, 401, www(e.cfg.wwwProof()))
	}
	wantsDpop := require != "dbsc" && require != "mtls" && !(require == "dbsc-or-dpop" && proofState == credentialAbsent)
	auth := readAuthorization(req.Headers["authorization"])
	// S-0063: na rota dpop-or-mtls, o pedido sem cabeçalho DPoP e sem esquema DPoP segue o caminho do certificado
	// (RFC 8705); quem traz DPoP prova tudo como na rota dpop.
	if require == "dpop-or-mtls" && proofState == credentialAbsent &&
		!(auth.state == credentialSingle && strings.EqualFold(auth.value.Scheme, "dpop")) {
		wantsDpop = false
	}
	// rota de token sem DPoP: o token é obrigatório e preso ao certificado
	certPath := (require == "mtls" || require == "dpop-or-mtls") && !wantsDpop
	if auth.state == credentialInvalid && !legacyBrowserAuthorization(require, proofState, req.Headers["authorization"]) {
		return g.deny(e, auth.reason, 401, www(e.cfg.wwwInvalidAccess()))
	}
	// Cabeçalho de identidade com outra grafia é ambíguo: o backend pode lê-lo como o canônico.
	if identitySpelling(req.Headers, e.remove) {
		return g.deny(e, "header.IDENTITY_SPELLING", 400, nil)
	}
	// Token fora do Authorization: com cnf é vinculado sem prova; access_token na query nunca vale em rota de
	// token. Na rota do navegador legado o access_token é da aplicação e segue com ela.
	// BK-UL03: na rota com limite de corpo declarado, o corpo acima dele é 413 em todo modo, o mesmo que a borda, o relay
	// e o WAF respondem à aplicação. A rota sem limite declarado segue a regra de sempre (o corpo não visto inteiro).
	if e.route.BodyLimit > 0 && bodyAbove(req, e.route.BodyLimit) {
		return g.deny(e, "request.BODY_TOO_LARGE", 413, nil)
	}
	// Um saldo de trabalho para o pedido inteiro: caminho, cabeçalhos e corpo tiram dele; cresce com o corpo que chegou,
	// até o limite da rota (BK-UL04).
	stray, unread, busy := g.searchTokens(req, e.route.Limit())
	if busy {
		return g.unavailable(e, "unavailable.BUSY")
	}
	e.stray = stray
	bodyUnknown := !req.BodySeen || unread
	// Formulário ou JSON que não chegou inteiro (ou que o gate não sabe abrir)
	// pode levar um token que o backend lê; numa rota de token, "não sei" não passa em monitor nem em off.
	// A recusa vem depois das extensões (o guard explica a própria recusa de corpo), antes de qualquer passagem.
	// Corpo num charset que o gate não lê (EBCDIC): Tomcat e ASP.NET decodificam o formulário com ele, e um token ou
	// um access_token escondido ali não aparece para o gate. Não se sabe o que o backend lê: não passa em modo nenhum.
	if len(req.Body) > 0 && !knownCharset(req.Headers) && bodyCanCarryToken(req.Headers, true) {
		return g.deny(e, "request.CHARSET_UNKNOWN", 415, nil)
	}
	// POST com corpo que pode levar _method e não foi visto inteiro, num caminho em que outro método cai em outra
	// rota: o backend pode executar esse outro método, e o gate não sabe; não passa em modo nenhum.
	if bodyUnknown && method == "POST" && bodyCanCarryToken(req.Headers, len(req.Body) > 0) {
		for _, m := range []string{"PUT", "PATCH", "DELETE"} {
			if e.cfg.RouteForHost(req.Authority, path, m).ID != e.route.ID {
				return g.deny(e, "request.BODY_NOT_INSPECTED", 413, nil)
			}
		}
	}
	e.bodyRefuse = e.cfg.RefuseUnseenBody && bodyUnknown && bodyCanCarryToken(req.Headers, len(req.Body) > 0)
	e.bodyBlock = bodyUnknown && e.mode != "enforce" && strings.Contains(require, "dpop") && bodyCanCarryToken(req.Headers, len(req.Body) > 0)
	// Authorization de outro esquema (Basic, "Token token=", Digest) pode carregar um token que o backend lê:
	// com cnf é vinculado sem prova; o sujeito vai ao cadastro.
	if auth.state != credentialInvalid && len(req.Headers["authorization"]) == 1 &&
		(auth.state == credentialOther || !strings.EqualFold(auth.value.Scheme, "dpop") && !strings.EqualFold(auth.value.Scheme, "bearer")) {
		r := scanDecoded(auth.value.Scheme + " " + auth.value.Token)
		if r.found {
			return g.deny(e, "token.SCHEME", 401, www(e.cfg.wwwInvalidAccess()))
		}
		e.stray.subs, e.stray.toks = append(e.stray.subs, r.subs...), append(e.stray.toks, r.toks...)
	}
	if e.stray.reason != "" && (e.stray.reason != "token.QUERY" || require != "reonboard") {
		return g.deny(e, e.stray.reason, 401, www(e.cfg.wwwInvalidAccess()))
	}
	// O cookie de sessão DBSC é conferido em toda rota, não só nas de sessão: o backend o lê em qualquer uma.
	if g.mods["dbsc"] != nil {
		if m, ok := g.mods["dbsc"].(ProofInputValidator); ok {
			if r := m.ValidateInput(req.Headers); !r.OK {
				return g.deny(e, r.Reason, r.Status, r.ResponseHeaders)
			}
		}
	}
	tokenFailure := auth.reason
	if auth.state == credentialSingle {
		a := auth.value
		if !strings.EqualFold(a.Scheme, "dpop") && !strings.EqualFold(a.Scheme, "bearer") {
			tokenFailure = "token.SCHEME"
		}
		e.scheme, e.token = &a.Scheme, &a.Token
		e.unverifiedCnf = unverifiedCnf(a.Token)
		// cnf que o gate não consegue ler com certeza (chave repetida, base64 de outra variante) pode ser lido pelo
		// backend: conta como vinculado.
		e.bound = e.unverifiedCnf != nil || cnfAmbiguous(a.Token)
	}
	// Rota do navegador (S-0018): sem DPoP nem token vinculado é o navegador da aplicação legada, decidido pelo
	// re-onboarding; o Authorization dele é da aplicação e segue intocado. Quem traz DPoP, esquema DPoP ou token
	// com cnf é aparelho nativo e prova tudo no núcleo, sem cair no navegador se falhar (BK-X3).
	native := proofState == credentialSingle || e.unverifiedCnf != nil || (e.scheme != nil && strings.EqualFold(*e.scheme, "dpop"))
	if require == "reonboard" && !native {
		e.scheme, e.token, e.bound = nil, nil, false
		return g.browserFlow(e, g.allow(e), false)
	}
	// Rota do navegador assinado (S-0046): sem DPoP é o navegador da aplicação legada, decidido pela assinatura do
	// Service Worker; quem traz DPoP é aparelho nativo e prova tudo no núcleo, como na rota dpop.
	if require == "browser-sig" && !native {
		e.scheme, e.token, e.bound = nil, nil, false
		return g.signedBrowser(e, g.allow(e))
	}

	// 1. proof DPoP, sem gravar jti
	var tokForProof *string
	if tokenFailure == "" {
		tokForProof = e.token
	}
	if wantsDpop {
		p, err := g.eng(e).proofs.Check(server.DPoPRequest{DPoP: req.Headers["dpop"], Method: method, HTU: e.htu, AccessToken: tokForProof})
		if err != nil {
			pe := err.(*server.ProofError)
			e.fail("proof."+string(pe.Reason), 401, www(pe.WWWAuthenticate()))
		} else {
			e.proof = p
		}
	}

	// 2. access token (só no caminho do token: na rota dbsc, e na mista sem cabeçalho DPoP, a sessão é a prova)
	if tokenFailure != "" {
		if wantsDpop || certPath {
			e.fail(tokenFailure, 401, e.invalidAccess())
		}
		if e.token != nil {
			e.sigRejected = g.signatureRejected(e, *e.token)
		}
	} else {
		claims, alg, err := g.eng(e).tokens.VerifyAlg(*e.token)
		if err != nil {
			te := err.(*server.TokenError)
			if te.Reason == "UNKNOWN_KEY" && !g.eng(e).jwks.Available() {
				e.down("unavailable.JWKS")
			} else {
				e.fail("token."+te.Reason, 401, www(e.cfg.wwwInvalidAccess()))
				e.sigRejected = signatureReason(te.Reason)
			}
		} else {
			e.claims, e.unverifiedCnf = claims, nil
			_, e.bound = claims["cnf"].(map[string]any)
			if e.route.ACR != "" && claims["acr"] != e.route.ACR {
				e.fail("token.ACR", 401, www(e.cfg.wwwInvalidAccess()))
			}
			e.conformanceToken(alg)
			g.revocation(e)
		}
	}

	// 3. certificado vindo da borda (BK-E11..E13)
	g.certificate(e)
	if e.route.mtls() && e.x5t == nil {
		e.fail("cert.MISSING", 403, nil)
	}

	// 4. vínculo do token (BK-S1)
	cnf := e.unverifiedCnf
	if e.claims != nil {
		cnf, _ = e.claims["cnf"].(map[string]any)
	}
	if e.token != nil && (e.claims != nil || e.unverifiedCnf != nil) {
		var jkt *string
		if e.proof != nil {
			jkt = &e.proof.JKT
		}
		r, err := server.CheckTokenBinding(cnf, e.scheme, jkt, e.x5t)
		if err != nil {
			e.fail("binding."+err.(*server.BindingError).Reason, 401, www(e.cfg.wwwInvalidAccess()))
		} else {
			if cnf != nil && cnf["x5t#S256"] != nil {
				e.certChecked = true
			}
			// Na rota dpop, e no caminho do token da rota mista, o token tem de ser vinculado: um token ao portador
			// com proof de uma chave qualquer não prova posse de nada (BK-S1).
			tokenPath := e.route.Require == "dpop" || (e.route.Require == "dbsc-or-dpop" && wantsDpop)
			if e.claims != nil && tokenPath && (r == server.Bearer || r == server.MTLS) {
				e.fail("binding.UNBOUND_TOKEN", 401, www(e.cfg.wwwInvalidAccess()))
			}
			// S-0063: na rota de certificado o token tem de ser preso a ele (RFC 8705 §3); na dpop-or-mtls, preso a
			// um dos dois, e o caminho DPoP aceita também o token preso ao certificado apresentado.
			if e.claims != nil && certPath && r != server.MTLS && r != server.DPoPAndMTLS {
				e.fail("binding.UNBOUND_TOKEN", 401, e.invalidAccess())
			}
			if e.claims != nil && require == "dpop-or-mtls" && wantsDpop && r == server.Bearer {
				e.fail("binding.UNBOUND_TOKEN", 401, www(e.cfg.wwwInvalidAccess()))
			}
		}
	}

	// Token de outro usuário fora do Authorization (cookie, outro cabeçalho, corpo), junto do token do pedido: o
	// backend pode agir como esse outro usuário, e nada prova posse por ele. Cliente legítimo não manda o token de
	// outra pessoa; não passa em modo nenhum, tenha ela aparelho ou não.
	if e.token != nil && len(e.stray.subs) > 0 {
		own := ""
		if s := e.sub(); s != nil {
			own = *s
		} else if e.claims != nil {
			own = subText(e.claims["sub"])
		} else {
			own = unverifiedSub(*e.token)
		}
		for _, s := range e.stray.subs {
			if s != own {
				return g.deny(e, "token.FOREIGN_SUBJECT", 401, www(e.cfg.wwwInvalidAccess()))
			}
		}
	}

	// 5. vínculo ao aparelho (BK-S5) e anti-downgrade pelo cadastro (BK-X3)
	// A rota que exige aparelho confere o aparelho em todo modo. As outras rotas consultam o cadastro só em modo
	// relaxado: quem já cadastrou aparelho não volta para o caminho em que um token sem posse basta, seja qual
	// for a exigência da rota. Em enforce a exigência da própria rota já decide, e o cadastro não entra.
	// O pedido que já cumpriu a exigência da rota (nenhuma falha até aqui) também não consulta: o modo relaxado não
	// tem o que relaxar nele, e a queda do cadastro não pode derrubar em monitor o que passa em enforce.
	// Isso só vale onde a exigência já foi conferida até aqui, que é o caminho de token. Nas rotas de sessão a
	// exigência é conferida no passo 6: nelas "nenhuma falha até aqui" não quer dizer que o pedido cumpriu, e a
	// consulta acontece sempre em modo relaxado. Consequência aceita pelo mantenedor: numa
	// rota de sessão em monitor ou off, o pedido com sessão aceita e um token com sub recebe 503 quando o cadastro
	// está fora do ar, embora passe em enforce. Sem a resposta do cadastro não dá para saber se o usuário tem
	// aparelho, e o lado seguro é não passar (teorema session_route_registry_down_never_allows_relaxed).
	deviceRoute := e.route.device()
	settled := (require == "dpop" || require == "mtls" || require == "dpop-or-mtls" || (require == "dbsc-or-dpop" && wantsDpop)) &&
		e.failure == "" && e.unavailable == ""
	if deviceRoute || (e.mode != "enforce" && !settled) {
		sub := e.sub()
		// token verificado sem sub: sem usuário não há vínculo a conferir, e passar calado pularia o BK-S5 (ST-116)
		if deviceRoute && e.claims != nil && sub == nil {
			e.fail("device.NO_SUBJECT", 403, nil)
		}
		var proofDev *server.DeviceRecord
		if e.proof != nil {
			dev, err := g.registry.FindByJKT(e.proof.JKT)
			proofDev = dev
			if err != nil {
				// Sem o cadastro não dá para saber se a chave do proof é de um aparelho vinculado: "não sei" nunca
				// vale como "não é" (achado pelo gerador de variantes).
				e.down("unavailable.REGISTRY")
				// Token já vinculado com a própria prova: o vínculo é sabido, e a exceção de off vale. Sem isso, não dá
				// para saber se a chave é de um aparelho vinculado e "não sei" nunca vale como "não é".
				if !e.bound {
					e.boundUnknown = true
				}
			} else {
				if deviceRoute && sub != nil {
					d, derr := server.CheckDevice(dev, sub, &e.proof.JKT, e.x5t)
					if derr != nil {
						e.fail("device."+derr.(*server.DeviceError).Reason, 403, nil)
					} else {
						e.device = d
						if e.x5t != nil {
							e.certChecked = true
						}
					}
				}
				if dev != nil && dev.Active {
					e.bound = true
				}
				// Token não verificado (JWKS fora) e sem cnf: não dá para saber se o aparelho da prova é do usuário do
				// token, e "não sei" nunca vale como "é".
				if dev != nil && sub == nil && e.claims == nil && e.token != nil && e.unverifiedCnf == nil {
					e.boundUnknown = true
				}
			}
		} else if proofState == credentialSingle {
			// A prova falhou (ath de outro token, por exemplo), mas a chave dela pode ser de um aparelho cadastrado:
			// a chave não verificada só pode elevar a proteção. Sem o cadastro, não dá para saber.
			if jkt, unknown := unverifiedProofJKT(req.Headers["dpop"][0]); unknown {
				// um backend leria uma chave que a leitura estrita não lê: não dá para saber de quem é
				e.boundUnknown = true
			} else if jkt != "" {
				dev, err := g.registry.FindByJKT(jkt)
				if err != nil {
					e.down("unavailable.REGISTRY")
					e.boundUnknown = true
				} else if dev != nil {
					e.bound = true
				}
			}
		}
		// O proof de uma chave qualquer não é o proof do aparelho (BK-X3): sem aparelho conferido para este
		// usuário, com ou sem proof, o cadastro diz se ele já tem um; se tiver, o pedido conta como vinculado
		// e não passa em modo nenhum. Sem resposta do cadastro, não dá para saber, e também não passa.
		// Um sujeito não verificado só pode elevar a proteção, nunca estabelecer ausência de vínculo.
		observedSub := sub
		if sub == nil && e.claims == nil && e.token != nil {
			if s := unverifiedSub(*e.token); s != "" {
				observedSub = &s
			}
		}
		// Todo sujeito que o backend pode ler conta: o do Authorization e o de cada token fora dele (query, cookie,
		// outro cabeçalho), com ou sem Authorization no pedido.
		var subjects []string
		if observedSub != nil {
			subjects = append(subjects, *observedSub)
		}
		// sub verificado que não é texto (número): sem sujeito para o vínculo, mas o backend o lê como texto; o
		// cadastro diz se esse usuário tem aparelho
		if sub == nil && e.claims != nil {
			if s := subText(e.claims["sub"]); s != "" {
				subjects = append(subjects, s)
			}
		}
		// sujeito verificado: o sub do token conferido pela assinatura; os outros (token não verificado, tokens
		// fora do Authorization) não provam nada e são conferidos um a um, mesmo que o pedido já seja vinculado
		verified := map[string]bool{}
		if sub != nil && e.claims != nil {
			verified[*sub] = true
		}
		if sub == nil && e.claims != nil {
			if s := subText(e.claims["sub"]); s != "" {
				verified[s] = true
			}
		}
		for _, s := range e.stray.subs {
			if e.device == nil || sub == nil || s != *sub {
				subjects = append(subjects, s)
			}
		}
		// cada sujeito é uma consulta ao cadastro; os sujeitos vêm do cliente: sem repetição e com teto. Mais que o
		// teto é não dá para conferir todos, e isso não passa.
		subjects = slices.Compact(slices.Sorted(slices.Values(subjects)))
		if len(subjects) > maxSubjects {
			return g.deny(e, "request.TOO_MANY_TOKENS", 401, www(e.cfg.wwwInvalidAccess()))
		}
		// ST-1120: o sub de um token cuja assinatura não confere, de vez (forjado, alg fora da lista, chave que o IdP não tem), é
		// texto de quem mandou: consultá-lo fazia do modo relaxado um oráculo de quem tem aparelho (401 para quem tem,
		// passagem para quem não tem). Vale para o token do Authorization e para os de fora dele (outro esquema, cookie,
		// outro cabeçalho, corpo): o sujeito só vai ao cadastro se vier de um token que não foi recusado assim, e a
		// resposta é a mesma tenha ele aparelho ou não. Cada token distinto de fora custa uma verificação de assinatura;
		// mais que maxStrayTokens é recusa, também a mesma para todos.
		asked, err := g.subjectsToAsk(e, sub, observedSub, verified)
		if err != nil {
			return g.deny(e, "request.TOO_MANY_TOKENS", 401, www(e.cfg.wwwInvalidAccess()))
		}
		for _, s := range subjects {
			if e.device != nil && sub != nil && s == *sub || e.bound && verified[s] {
				continue // aparelho do sujeito verificado já conferido, ou vínculo do token verificado já sabido
			}
			if !asked[s] {
				continue // só veio de token recusado pela assinatura
			}
			b, err := g.registry.HasBoundDevice(s)
			if err != nil {
				e.down("unavailable.REGISTRY")
				e.boundUnknown = true
			} else if b {
				e.bound = true
				// Sujeito não verificado (JWKS fora, token forjado com cnf próprio, token de outra pessoa num cookie)
				// que tem aparelho, e a prova não é de um aparelho dele: não dá para saber se há posse, e isso não
				// passa em modo nenhum, nem com a credencial vinculada de quem mandou.
				if !verified[s] && (proofDev == nil || proofDev.Subject != s) {
					e.boundUnknown = true
				}
			}
		}
	}

	// 6. módulos (DBSC, step-up)
	var needed []ProofModule
	if require == "dbsc" || (require == "dbsc-or-dpop" && !wantsDpop) {
		needed = append(needed, g.mods["dbsc"])
	}
	if len(e.route.StepUp) > 0 {
		needed = append(needed, g.mods["step-up"])
	}
	for _, m := range needed {
		g.module(e, m)
	}
	// BK-X3: na rota dbsc-or-dpop, um cabeçalho DPoP escolhe o caminho do token, mas não dispensa a prova da
	// sessão DBSC vinculada que o pedido traz: sem ela, o cookie de sessão de outra pessoa passaria junto com
	// uma credencial DPoP válida de quem o roubou. O módulo diz se a sessão existe; se existir, ele confere a
	// prova dela como na rota dbsc. Sem resposta do módulo, não dá para saber, e o pedido não passa.
	// Fora das rotas de sessão vale o mesmo: uma sessão DBSC vinculada nunca passa sem a prova dela (BK-X3).
	sessionRoute := require == "dbsc" || require == "dbsc-or-dpop"
	if (require == "dbsc-or-dpop" && wantsDpop) || (!sessionRoute && g.mods["dbsc"] != nil) {
		m := g.mods["dbsc"]
		if bound, err := m.Bound(g.context(e)); err != nil {
			e.down("unavailable.MODULE")
			e.boundUnknown = true
		} else if bound {
			g.module(e, m)
		}
	}

	// 7. modo e jti gravado só no fim
	v := g.verdict(e)
	if v == server.Allow && e.proof != nil && e.failure == "" {
		fresh, err := g.eng(e).proofs.Record(e.proof)
		switch {
		case err != nil:
			e.down("unavailable.REPLAY_CACHE")
			v = g.verdict(e)
		case !fresh:
			e.fail("proof.JTI", 401, www(e.cfg.wwwProof()))
			v = g.verdict(e)
		}
	}
	var d Decision
	if require == "reonboard" && v == server.Allow {
		return g.browserFlow(e, g.allow(e), e.device != nil && e.failure == "" && e.unavailable == "")
	}
	switch v {
	case server.Deny:
		d = g.deny(e, e.failure, e.failureStatus, e.failureHeaders)
		if e.challenge {
			d.Kind = "challenge"
		}
	case server.Unavailable:
		d = g.unavailable(e, e.unavailable)
	default:
		d = g.allow(e)
	}
	out := g.extensions(e, d)
	// O corpo não inspecionado só importa para o pedido que passa por causa do modo relaxado: nele, um token
	// escondido no corpo seria aceito sem prova. O pedido que cumpriu a exigência da rota passa igual em enforce,
	// onde o corpo não é inspecionado; recusá-lo só em modo relaxado quebrava o cliente conforme (aceito pelo mantenedor;
	// regra inteira em spec/suite/adapters.md, "O corpo do pedido").
	// gate.refuseUnseenBody recusa também o conforme: quem prova o próprio aparelho poderia levar o token de outra
	// pessoa na parte que o gate não viu.
	if out.Forward && (e.bodyRefuse || e.bodyBlock && (e.failure != "" || e.unavailable != "")) {
		out = g.deny(e, "request.BODY_NOT_INSPECTED", 413, nil)
		g.observe(e, out)
		return out
	}
	if v == server.Allow && out.Forward && g.ch != nil {
		c, challenged := g.challenge(e, out)
		if challenged {
			g.observe(e, c)
			return c
		}
		out = c
	}
	g.observe(e, d)
	return out
}

// challenge é o desafio anti-robô (S-0032): roda só no pedido que o núcleo e as extensões deixariam passar, depois
// de toda recusa e do jti gravado (BK-CH03); aparelho cadastrado ou token vinculado ao certificado ficam isentos
// (BK-CH04). O risco do pedido (S-0033) estende o desafio e sobe a dificuldade, nunca recusa sozinho. Devolve a
// recusa 429 com o desafio e true, ou a decisão d com o passe para o cliente e false; as duas levam o risco.
func (g *Gate) challenge(e *eval, d Decision) (Decision, bool) {
	risk := g.risk(e)
	o := g.ch.Evaluate(challenge.Request{Subject: e.subject(), Headers: e.req.Headers, RemoteIP: e.req.SourceAddress,
		Exempt: e.device != nil || e.certChecked && e.failure == "", Risk: risk,
		Navigation: challenge.Navigation(e.req.Method, e.req.Headers)})
	if !o.Pass {
		mode, route := e.where()
		return Decision{Kind: "challenge", Status: 429, Reason: o.Reason, Mode: mode, RouteID: route, Remove: d.Remove,
			ResponseHeaders: o.ResponseHeaders, Body: o.Body, Risk: &risk}, true
	}
	d.Risk = &risk
	d.ResponseCookies = append(append([]string(nil), d.ResponseCookies...), o.Cookies...)
	d = stripPassCookie(d, e.req.Headers["cookie"])
	if len(o.ResponseHeaders) > 0 {
		h := make(map[string]string, len(d.ResponseHeaders)+len(o.ResponseHeaders))
		for k, x := range d.ResponseHeaders {
			h[k] = x
		}
		for k, x := range o.ResponseHeaders {
			h[k] = x
		}
		d.ResponseHeaders = h
	}
	return d, false
}

// stripPassCookie tira o cookie do passe do desafio antes do backend (BK-CH53): o backend nunca vê o passe, como
// nunca vê possessio-pass. Se outro módulo já reescreveu Cookie, parte dessa linha.
func stripPassCookie(d Decision, lines []string) Decision {
	if v, ok := d.Set["cookie"]; ok {
		lines = []string{v}
	}
	rest, had := challenge.StripPassCookie(lines)
	if !had {
		return d
	}
	set := make(map[string]string, len(d.Set)+1)
	for k, x := range d.Set {
		set[k] = x
	}
	delete(set, "cookie")
	if rest == "" {
		d.Remove = append(append([]string(nil), d.Remove...), "cookie")
	} else {
		set["cookie"] = rest
	}
	d.Set = set
	return d
}

func (g *Gate) module(e *eval, m ProofModule) {
	ctx := g.context(e)
	bound, err := m.Bound(ctx)
	if err == nil && bound {
		e.bound = true
	}
	var r ModuleResult
	if err == nil {
		r, err = m.Evaluate(ctx)
	}
	if err != nil {
		e.down("unavailable.MODULE")
		e.boundUnknown = true
		return
	}
	if r.OK {
		e.amr = append(e.amr, r.AMR...)
		return
	}
	if r.Status != 401 && r.Status != 403 {
		r.Status = 403
	}
	if e.failure == "" && r.Challenge {
		e.challenge = true
	}
	e.fail(r.Reason, r.Status, r.ResponseHeaders)
}

func (g *Gate) verdict(e *eval) server.Verdict {
	v := server.DecideMode(e.mode, e.bound, e.failure == "", e.unavailable == "")
	if v == server.Allow && e.boundUnknown {
		return server.Unavailable
	}
	// Em off, pedido vinculado com dependência fora (cadastro, JWKS ou cache de replay) não passa, nem o token com cnf
	// e a própria prova: sem o cadastro a revogação do aparelho não é conferida, e sem o cache a prova pode ser repetida.
	// Falha fechada em todo modo, sem a exceção do cnf.
	if v == server.Allow && e.mode == "off" && e.bound && e.unavailable != "" {
		return server.Unavailable
	}
	if v == server.Deny && e.failure == "" {
		return server.Unavailable
	}
	return v
}

func (g *Gate) allow(e *eval) Decision {
	clean := e.failure == "" && e.unavailable == ""
	reason := e.failure
	if reason == "" {
		reason = e.unavailable
	}
	kind := "allow"
	if !clean && e.mode == "monitor" {
		kind = "monitor-allow"
	}
	var amr []string
	if l, ok := e.claims["amr"].([]any); ok {
		for _, o := range l {
			if s, ok := o.(string); ok {
				amr = append(amr, s)
			}
		}
	}
	amr = append(amr, e.amr...)
	c := server.ContextClaims{Aud: e.route.Backend, Sub: e.sub(), AMR: amr, Mode: e.mode, HTM: strings.ToUpper(e.req.Method),
		HTU: e.htu, RID: e.req.RequestID, ChecksFailed: !clean}
	if e.device != nil {
		c.DeviceID = &e.device.DeviceID
	}
	if e.proof != nil {
		c.JKT = &e.proof.JKT
	}
	if e.certChecked && e.failure == "" {
		c.X5tS256 = e.x5t
	}
	c.BH, c.HQ = bindingHashes(e.req)
	if s, ok := e.claims["acr"].(string); ok {
		c.ACR = &s
	}
	jws, err := g.eng(e).signer.Sign(c)
	if err != nil {
		return g.unavailable(e, "unavailable.INTERNAL")
	}
	set := map[string]string{"possessio-context": jws}
	if p, ok := e.cfg.PlainHeaders[e.route.Backend]; ok && g.clock().Before(p.ExpiresAt) {
		if s := e.sub(); s != nil {
			set["x-possessio-user"] = *s
		}
		if e.device != nil {
			set["x-possessio-device"] = e.device.DeviceID
		}
		set["x-possessio-mode"] = e.mode
		// Sem isto o backend de cabeçalhos simples não distingue o pedido conferido do repassado com checagem
		// recusada (BK-X10): o usuário e o aparelho acima são os que o cliente apresentou.
		set["x-possessio-checks"] = "passed"
		if !clean {
			set["x-possessio-checks"] = "failed"
		}
	}
	return Decision{Forward: true, Kind: kind, Status: 200, Reason: reason, Mode: e.mode, RouteID: e.route.ID, Set: set, Remove: e.remove,
		RateKey: e.rateKey()}
}

// rateKey is the key of the per-device bucket after the gate (S-0029, BK-L7-13): the registered device, else the key
// of a verified DPoP proof, else a checked certificate. A request with any failure gets no key, so an unverified
// claim can never spend another device's bucket.
func (e *eval) rateKey() string {
	switch {
	case e.failure != "" || e.unavailable != "":
		return ""
	case e.device != nil && e.device.DeviceID != "":
		return "device:" + e.device.DeviceID
	case e.proof != nil && e.proof.JKT != "":
		return "jkt:" + e.proof.JKT
	case e.certChecked && e.x5t != nil && *e.x5t != "":
		return "x5t:" + *e.x5t
	}
	return ""
}

func body(reason string) string {
	switch {
	case reason == "":
		return ""
	case reason == "proof.MISSING":
		return `{"error":"invalid_token"}`
	case strings.HasPrefix(reason, "proof."):
		return `{"error":"invalid_dpop_proof"}`
	case strings.HasPrefix(reason, "token.") || strings.HasPrefix(reason, "binding."):
		return `{"error":"invalid_token"}`
	}
	return `{"error":"forbidden"}`
}

func (e *eval) where() (mode, route string) {
	mode = e.mode
	if mode == "" {
		mode = "enforce"
	}
	if e.route != nil {
		route = e.route.ID
	}
	return
}

func (g *Gate) deny(e *eval, reason string, status int, h map[string]string) Decision {
	mode, route := e.where()
	b, h := problem(e.cfg, status, body(reason), h)
	return Decision{Kind: "deny", Status: status, Reason: reason, Mode: mode, RouteID: route, Remove: e.remove, ResponseHeaders: h, Body: b}
}

func (g *Gate) unavailable(e *eval, reason string) Decision {
	mode, route := e.where()
	b, h := problem(e.cfg, 503, `{"error":"temporarily_unavailable","reason":`+server.Quote(reason)+`}`, map[string]string{"retry-after": "5"})
	return Decision{Kind: "deny", Status: 503, Reason: reason, Mode: mode, RouteID: route, Remove: e.remove, ResponseHeaders: h, Body: b}
}

func (g *Gate) identityHeaders(e *eval) {
	seen := map[string]bool{}
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			e.remove = append(e.remove, n)
		}
	}
	for _, h := range IdentityHeaders {
		add(h)
	}
	for _, h := range challenge.Headers {
		add(h)
	}
	for _, h := range challenge.SignalHeaders {
		add(h)
	}
	// Backends que trocam "_" por "-" (CGI, WSGI, alguns proxies) leem X_Possessio_User como o cabeçalho de
	// identidade: a grafia com sublinhado sai junto.
	reserved := map[string]bool{}
	for _, h := range e.remove {
		reserved[h] = true
	}
	for h := range e.req.Headers {
		n := strings.ReplaceAll(strings.ToLower(h), "_", "-")
		if strings.HasPrefix(n, "x-possessio-") || (n != h && reserved[n]) {
			add(h)
		}
	}
	// Certificado só da borda e só da fonte configurada (BK-E11, BK-OS03): os cabeçalhos das outras fontes nunca
	// chegam ao backend, venham de quem vierem; os da fonte configurada saem quando o chamador não é a borda.
	active := map[string]bool{}
	for _, h := range e.cfg.ActiveCertificateHeaders() {
		active[h] = true
	}
	for _, h := range e.cfg.CertificateHeaders() {
		if !active[h] || !e.req.EdgeCaller {
			add(h)
		}
	}
}

func (g *Gate) certificate(e *eval) {
	if !e.req.EdgeCaller {
		return
	}
	switch e.cfg.CertificateSource {
	case CertSourceXFCC:
		g.certificateXFCC(e)
	case CertSourceHeader:
		g.certificateHeader(e)
	default:
		g.certificateRFC9440(e)
	}
	if e.x5t == nil && e.failure == "" {
		g.warnOtherSource(e)
	}
}

// warnOtherSource avisa no log, uma vez por par fonte e cabeçalho, quando a borda manda o certificado por uma fonte
// que a configuração não usa. É o caso de quem atualiza com XFCC sem declarar edge.certificateSource: a fonte vira a
// RFC 9440, o certificado não é lido e a rota que o exige recusa com cert.MISSING (falha fechada); o log diz o porquê.
func (g *Gate) warnOtherSource(e *eval) {
	active := map[string]bool{}
	for _, h := range e.cfg.ActiveCertificateHeaders() {
		active[h] = true
	}
	for _, h := range e.cfg.CertificateHeaders() {
		if active[h] || len(e.req.Headers[h]) == 0 {
			continue
		}
		if _, seen := g.srcWarned.LoadOrStore(e.cfg.CertificateSource+" "+h, true); !seen {
			log.Printf("possessio-gate: aviso: a borda mandou o certificado em %s, mas edge.certificateSource é %s: ele não é lido e "+
				"rota que exige certificado recusa (cert.MISSING); declare edge.certificateSource com a fonte da borda (S-0062)",
				h, e.cfg.CertificateSource)
		}
		return
	}
}

// certificateRFC9440 lê Client-Cert e Client-Cert-Chain (RFC 9440), a fonte padrão (S-0062, BK-OS01..OS02). A
// cadeia vem sem a folha; sem Client-Cert, uma cadeia sozinha é recusada (RFC 9440 seção 2.3).
func (g *Gate) certificateRFC9440(e *eval) {
	leafLines := e.req.Headers["client-cert"]
	chainLines := e.req.Headers["client-cert-chain"]
	if len(leafLines) == 0 {
		if len(chainLines) > 0 {
			e.fail("cert.MALFORMED", 403, nil)
		}
		return
	}
	if len(leafLines) > 1 {
		e.fail("cert.XFCC_MULTIPLE", 403, nil)
		return
	}
	limits := server.DefaultCertLimits
	if g.certs != nil {
		limits = g.certs.Limits()
	}
	der, err := server.ParseClientCert(leafLines)
	if errors.Is(err, server.ErrXfccTooLarge) || (err == nil && len(der) > limits.MaxCertDER) {
		e.fail("cert.TOO_LARGE", 403, nil)
		return
	}
	if err != nil {
		e.fail("cert.MALFORMED", 403, nil)
		return
	}
	chain, err := server.ParseClientCertChain(chainLines, limits.MaxDepth)
	if errors.Is(err, server.ErrXfccTooLarge) {
		e.fail("cert.TOO_LARGE", 403, nil)
		return
	}
	if err != nil {
		e.fail("cert.MALFORMED", 403, nil)
		return
	}
	if reason := g.checkChain(der, chain, limits); reason != "" {
		e.fail(reason, 403, nil)
		return
	}
	x := server.X5tS256(der)
	e.x5t = &x
}

// certificateXFCC lê o x-forwarded-client-cert do Envoy (e do F5 XC, que usa Envoy): adaptador opcional, só com
// edge.certificateSource xfcc (S-0062, BK-OS04).
func (g *Gate) certificateXFCC(e *eval) {
	xfcc := e.req.Headers[xfccHeader]
	if len(xfcc) == 0 {
		return
	}
	if len(xfcc) > 1 {
		e.fail("cert.XFCC_MULTIPLE", 403, nil)
		return
	}
	els, err := server.ParseXfccLimited(xfcc[0])
	if errors.Is(err, server.ErrXfccTooLarge) {
		e.fail("cert.TOO_LARGE", 403, nil)
		return
	}
	if err != nil {
		e.fail("cert.MALFORMED", 403, nil)
		return
	}
	if len(els) != 1 {
		e.fail("cert.XFCC_MULTIPLE", 403, nil)
		return
	}
	el := els[0]
	if e.cfg.XfccBy != "" && (el.By == nil || *el.By != e.cfg.XfccBy) {
		e.fail("cert.XFCC_BY", 403, nil)
		return
	}
	limits := server.DefaultCertLimits
	if g.certs != nil {
		limits = g.certs.Limits()
	}
	der, has, err := el.CertificateDERLimited(limits.MaxCertDER)
	if errors.Is(err, server.ErrXfccTooLarge) {
		e.fail("cert.TOO_LARGE", 403, nil)
		return
	}
	if err != nil {
		e.fail("cert.MALFORMED", 403, nil)
		return
	}
	// BK-EX10..EX16: tamanho, forma e cadeia antes de o x5t valer para qualquer vínculo.
	if has {
		if reason := g.checkCertificate(el, der, limits); reason != "" {
			e.fail(reason, 403, nil)
			return
		}
	} else if el.Hash != nil && g.certs != nil {
		e.fail("cert.UNVERIFIED", 403, nil) // com CA configurada, só o hash não basta
		return
	}
	var fromCert, fromHash *string
	if has {
		x := server.X5tS256(der)
		fromCert = &x
	}
	if el.Hash != nil {
		x, err := el.X5t()
		if err != nil {
			e.fail("cert.MALFORMED", 403, nil)
			return
		}
		fromHash = &x
	}
	if fromCert != nil && fromHash != nil && *fromCert != *fromHash {
		e.fail("cert.HASH_MISMATCH", 403, nil)
		return
	}
	if fromCert != nil {
		e.x5t = fromCert
	} else {
		e.x5t = fromHash
	}
}

func (g *Gate) observe(e *eval, d Decision) {
	if e.route == nil || !e.route.device() || e.proof == nil {
		return
	}
	outcome := d.Reason
	if d.Forward {
		outcome = d.Kind
	}
	o := Observation{At: g.clock(), Sub: e.sub(), JKT: &e.proof.JKT, X5t: e.x5t, RouteID: &e.route.ID, Outcome: &outcome}
	if e.device != nil {
		o.DeviceID = &e.device.DeviceID
	}
	g.observer.Offer(o)
}

// certificateHeader lê o certificado em PEM url-encoded de um cabeçalho próprio da borda (edge.certificateSource
// header, edge.certificateHeader).
func (g *Gate) certificateHeader(e *eval) {
	v := e.req.Headers[e.cfg.CertificateHeader]
	if len(v) == 0 {
		return
	}
	if len(v) != 1 {
		e.fail("cert.XFCC_MULTIPLE", 403, nil)
		return
	}
	pem, err := url.QueryUnescape(v[0])
	if err != nil {
		e.fail("cert.MALFORMED", 403, nil)
		return
	}
	el := server.XfccElement{Cert: &pem}
	limits := server.DefaultCertLimits
	if g.certs != nil {
		limits = g.certs.Limits()
	}
	der, _, err := el.CertificateDERLimited(limits.MaxCertDER)
	if errors.Is(err, server.ErrXfccTooLarge) {
		e.fail("cert.TOO_LARGE", 403, nil)
		return
	}
	if err != nil {
		e.fail("cert.MALFORMED", 403, nil)
		return
	}
	// A mesma política do XFCC (BK-EX10..EX16) antes de o x5t valer.
	if reason := g.checkCertificate(el, der, limits); reason != "" {
		e.fail(reason, 403, nil)
		return
	}
	x := server.X5tS256(der)
	e.x5t = &x
}

// unverifiedCnf lê o cnf do token sem verificar a assinatura: só para o anti-downgrade, que só recusa mais.
func unverifiedCnf(jwt string) map[string]any {
	p := strings.Split(jwt, ".")
	if len(p) != 3 || len(p[1]) > maxScan {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p[1], "="))
	if err != nil {
		return nil
	}
	claims, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return nil
	}
	cnf, _ := claims["cnf"].(map[string]any)
	return cnf
}

// unverifiedClaims lê o payload de um JWT sem conferir nada; nil se não for um JWT legível.
func unverifiedClaims(jwt string) map[string]any {
	p := strings.Split(jwt, ".")
	if len(p) != 3 || len(p[1]) > maxScan {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p[1], "="))
	if err != nil {
		return nil
	}
	claims, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return nil
	}
	return claims
}

// errTooManyStrayTokens: o pedido traz mais tokens distintos fora do Authorization do que o gate confere.
var errTooManyStrayTokens = errors.New("tokens demais fora do Authorization")

// subjectsToAsk diz que sujeitos vêm de um token que não foi recusado pela assinatura: o verificado, o do Authorization
// não verificado (JWKS fora, esquema errado com assinatura que confere) e os de fora cujo token confere ou não se sabe.
func (g *Gate) subjectsToAsk(e *eval, sub, observedSub *string, verified map[string]bool) (map[string]bool, error) {
	asked := map[string]bool{}
	for s := range verified {
		asked[s] = true
	}
	if observedSub != nil && (sub != nil || !e.sigRejected) {
		asked[*observedSub] = true
	}
	if distinctTokens(e.stray.toks) > maxStrayTokens {
		return nil, errTooManyStrayTokens
	}
	rejected := map[string]bool{}
	for i, s := range e.stray.subs {
		if asked[s] {
			continue
		}
		if i >= len(e.stray.toks) {
			asked[s] = true
			continue
		}
		tok := e.stray.toks[i]
		rej, seen := rejected[tok]
		if !seen {
			rej = g.signatureRejected(e, tok)
			rejected[tok] = rej
		}
		if !rej {
			asked[s] = true
		}
	}
	return asked, nil
}

// distinctTokens: quantos tokens diferentes há na lista.
func distinctTokens(toks []string) int {
	seen := make(map[string]struct{}, len(toks))
	for _, t := range toks {
		seen[t] = struct{}{}
	}
	return len(seen)
}

// signatureReason: o motivo de recusa do token é da assinatura, de vez: forma, alg fora da lista, chave que o JWKS
// no ar não tem, assinatura que não confere. Expirado, emissor e audiência vêm depois da assinatura conferida, e o sub
// desses é do IdP.
func signatureReason(reason string) bool {
	switch reason {
	case "MALFORMED", "ALG", "UNKNOWN_KEY", "SIGNATURE":
		return true
	}
	return false
}

// signatureRejected confere só a assinatura de um token que o pedido não chegou a verificar (esquema errado, por
// exemplo): recusada de vez, o sub dele não vai ao cadastro. Chave desconhecida com o JWKS fora do ar é "não sei", e
// o sub continua indo ao cadastro, que só pode elevar a proteção.
func (g *Gate) signatureRejected(e *eval, token string) bool {
	en := g.eng(e)
	_, _, _, err := server.VerifySignedJWT(token, en.tokens.Keys, en.tokens.Algs)
	if err == nil {
		return false
	}
	te, ok := err.(*server.TokenError)
	if !ok || te.Reason == "UNKNOWN_KEY" && !en.jwks.Available() {
		return false
	}
	return signatureReason(te.Reason)
}

// unverifiedSub é o sub de um token não verificado, só para perguntar ao cadastro (BK-X3).
func unverifiedSub(jwt string) string {
	return subText(unverifiedClaims(jwt)["sub"])
}

// subText lê o sub como o backend leria: texto, ou número escrito como texto.
func subText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil, bool, map[string]any, []any:
		return ""
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return floatText(x)
	default:
		return ""
	}
}

// floatText escreve o número como um backend comum o escreveria (o mesmo formato do encoding/json).
func floatText(f float64) string {
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return ""
	}
	format := byte('f')
	if abs := math.Abs(f); abs != 0 && (abs < 1e-6 || abs >= 1e21) {
		format = 'e'
	}
	b := strconv.AppendFloat(nil, f, format, -1, 64)
	if format == 'e' {
		// e-09 vira e-9
		if n := len(b); n >= 4 && b[n-4] == 'e' && b[n-3] == '-' && b[n-2] == '0' {
			b[n-2] = b[n-1]
			b = b[:n-1]
		}
	}
	return string(b)
}

// NewRequestID para pedido sem x-request-id.
func NewRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// checkCertificate devolve o motivo da recusa, ou "" (BK-EX10..EX16), para o certificado do XFCC ou do cabeçalho
// próprio.
func (g *Gate) checkCertificate(el server.XfccElement, der []byte, limits server.CertLimits) string {
	var chain [][]byte
	if g.certs != nil {
		var cerr error
		chain, cerr = el.ChainDERLimited(limits.MaxDepth + 1)
		switch {
		case errors.Is(cerr, server.ErrXfccTooLarge):
			return "cert.TOO_LARGE"
		case cerr != nil:
			return "cert.MALFORMED"
		}
		if len(chain) > 0 {
			if string(chain[0]) != string(der) {
				return "cert.MALFORMED" // o Envoy manda a folha primeiro no Chain
			}
			chain = chain[1:]
		}
	}
	return g.checkChain(der, chain, limits)
}

// checkChain aplica a política à folha e às intermediárias apresentadas (sem a folha), igual para toda fonte. Sem a
// CA de aparelhos, só a forma da folha vale e a cadeia apresentada não muda nada.
func (g *Gate) checkChain(der []byte, chain [][]byte, limits server.CertLimits) string {
	var err error
	if g.certs == nil {
		_, err = server.CheckCertShape(limits, der)
	} else {
		_, err = g.certs.Check(der, chain)
	}
	var ce *server.CertError
	if errors.As(err, &ce) {
		return ce.Reason
	}
	if err != nil {
		return "cert.MALFORMED"
	}
	return ""
}

// unverifiedProofJKT é a impressão da chave no cabeçalho do proof, sem conferir a assinatura: só serve para
// perguntar ao cadastro se a chave é de um aparelho. unknown=true quando a leitura estrita recusa um cabeçalho
// em que um backend tolerante acharia uma chave (jwk repetido, com escape, em outra caixa).
func unverifiedProofJKT(proof string) (jkt string, unknown bool) {
	head, _, ok := strings.Cut(strings.TrimSpace(proof), ".")
	if !ok {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(head, "="))
	if err != nil {
		return "", false
	}
	h, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		keys, ok := lenientjson.TopLevelKeys(raw)
		if !ok {
			return "", strings.Contains(strings.ToLower(string(raw)), `"jwk"`)
		}
		return "", slices.ContainsFunc(keys, func(k string) bool { return strings.EqualFold(k, "jwk") })
	}
	jwk, ok := h["jwk"].(map[string]any)
	if !ok {
		return "", false
	}
	t, err := server.Thumbprint(jwk)
	if err != nil {
		return "", false
	}
	return t, false
}

// cnfAmbiguous: o trecho do meio, decodificado por qualquer variante de base64 que um backend aceite, tem uma
// chave cnf (em qualquer caixa, repetida, ou com escape), mas a leitura estrita do gate não acha um cnf objeto.
// "Não sei se é vinculado" nunca vale como "não é". Um "cnf" dentro de um valor (jti, nonce) não conta.
func cnfAmbiguous(jwt string) bool {
	p := strings.Split(strings.TrimSpace(jwt), ".")
	if len(p) != 3 {
		return false
	}
	if len(p[1]) > maxScan {
		return true
	}
	seg := strings.TrimRight(p[1], "=")
	var raw []byte
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(seg); err == nil {
			raw = b
			break
		}
	}
	if raw == nil || !strings.Contains(strings.ToLower(string(raw)), "cnf") && !strings.Contains(string(raw), `\u`) {
		return false
	}
	// Leitura tolerante, como a de um backend: chaves do objeto de cima, com escapes desfeitos e sem recusar repetição.
	keys, ok := lenientjson.TopLevelKeys(raw)
	if !ok {
		// não é objeto JSON que um backend leia inteiro; se o texto cru fala de cnf, não dá para saber
		return strings.Contains(strings.ToLower(string(raw)), `"cnf"`)
	}
	hasKey := slices.ContainsFunc(keys, func(k string) bool { return strings.EqualFold(k, "cnf") })
	return hasKey && unverifiedCnf(jwt) == nil
}

// maxSubjects é o maior número de sujeitos distintos que um pedido leva ao cadastro.
const maxSubjects = 8

// maxStrayTokens é o maior número de tokens distintos fora do Authorization cuja assinatura um pedido faz o gate conferir
// antes de levar o sub ao cadastro. Medido: N tokens, colados num só valor ou em valores separados, geram N candidatos
// (TestPastedStrayTokensUpToMaxSubjectsAreNotCapped); o teto é uma folga de 8 vezes maxSubjects e limita o custo a 64
// verificações de assinatura por pedido (TestStrayTokenCapBoundary).
const maxStrayTokens = 8 * maxSubjects

// revocation confere o token contra os sinais do provedor (BK-RV10). Cai com 401 invalid_token, que manda o cliente
// buscar token novo; o provedor, que emitiu o sinal, decide se emite.
func (g *Gate) revocation(e *eval) {
	if g.rev == nil {
		return
	}
	iss, _ := e.claims["iss"].(string)
	sid, _ := e.claims["sid"].(string)
	iat, hasIat := e.claims["iat"].(int64)
	why, err := g.rev.Revoked(iss, subText(e.claims["sub"]), sid, iat, hasIat)
	switch {
	case err != nil:
		e.down("unavailable.REVOCATION")
	case why == "BLOCKED":
		e.fail("token.ACCOUNT_DISABLED", 401, e.invalidAccess())
	case why == "SESSION":
		e.fail("token.SESSION_REVOKED", 401, e.invalidAccess())
	case why != "":
		e.fail("token.REVOKED", 401, e.invalidAccess())
	}
}

// bindingHashes devolve bh e hq do Possessio-Context (BK-RY10, BK-RY11). bh só quando o gate viu o corpo inteiro, ou
// quando o pedido não tem corpo (sem transfer-encoding e com content-length ausente ou zero): o hash de um corpo
// visto pela metade não prova nada, e o relay recusa o pedido com corpo sem bh. hq sempre, sobre a query crua.
func bindingHashes(req *CheckRequest) (bh, hq *string) {
	empty := len(req.Body) == 0 && len(req.Headers["transfer-encoding"]) == 0
	for _, v := range req.Headers["content-length"] {
		if strings.TrimSpace(v) != "0" {
			empty = false
		}
	}
	if req.BodySeen || empty {
		b := server.BindingDigest(req.Body)
		bh = &b
	}
	q := ""
	if i := strings.IndexByte(req.RawPath, '?'); i >= 0 {
		q = req.RawPath[i+1:]
	}
	h := server.BindingDigest([]byte(q))
	return bh, &h
}
