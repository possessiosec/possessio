// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package gate é o decisor do BK-E21 sobre o validador de go/server, com a configuração
// possessio-gate.json, o ext_authz do Envoy e as dependências Redis e PostgreSQL. Passa os
// casos de spec/contract/gate-cases.json (contract_test.go). Módulos de prova (DBSC em go/dbsc, step-up) e
// extensões que só restringem (guard em go/guard) entram por Options (spi.go). Ainda fora: o módulo step-up,
// recarga da configuração e TLS no ext_authz.
package gate

import (
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/bodylimit"
	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// MaxRelax é o prazo máximo de monitor e off (BK-X4).
const MaxRelax = 30 * 24 * time.Hour

// MaxPlainHeaders é o prazo máximo da exceção de cabeçalhos simples (BK-X14).
const MaxPlainHeaders = 90 * 24 * time.Hour

// MaxSetAtSkew — setAt de modo relaxado mais no futuro que isso não carrega (BK-X4, R10).
const MaxSetAtSkew = 5 * time.Minute

// Route é uma rota protegida (BK-E23).
type Route struct {
	ID, Match, Origin, Backend, Require, ACR, Owner, ChangedBy string
	Methods                                                    map[string]bool
	StepUp                                                     []string
	Mode                                                       string
	ExpiresAt                                                  time.Time // modo fora de enforce vence (BK-X4)
	BrowserSig                                                 bool      // assinatura do navegador (S-0046)
	// BodyLimit é o maior corpo da rota, em bytes, inclusive (BK-UL01): o mesmo número que a borda, o relay e o WAF
	// aplicam à aplicação. Zero é o padrão de 64 KiB (bodylimit.Default).
	BodyLimit int
}

// Limit é o maior corpo que a rota aceita: o declarado, ou o padrão de 64 KiB.
func (r *Route) Limit() int { return bodylimit.OrDefault(r.BodyLimit) }

// RouteKey é a chave de casamento: sem caixa e sem a barra final (ST-115). O htu continua com o caminho como veio.
func RouteKey(path string) string {
	k := strings.ToLower(path)
	if len(k) > 1 && strings.HasSuffix(k, "/") {
		k = k[:len(k)-1]
	}
	return k
}

func (r *Route) prefix() bool { return strings.HasSuffix(r.Match, "/**") }

func (r *Route) matchKey() string {
	base := r.Match
	if r.prefix() {
		base = base[:len(base)-3]
	}
	if base == "" {
		base = "/"
	}
	return RouteKey(base)
}

// matches casa sem caixa e sem barra final: /PIX/transfer e /pix/transfer/ caem na rota de /pix/transfer.
func (r *Route) matches(path, method string) bool {
	if len(r.Methods) > 0 && !r.Methods[method] {
		return false
	}
	p, m := RouteKey(path), r.matchKey()
	if r.prefix() {
		if m == "/" {
			return strings.HasPrefix(p, "/")
		}
		return p == m || strings.HasPrefix(p, m+"/")
	}
	return p == m
}

func (r *Route) collides(o *Route) bool {
	// Origens diferentes são hosts diferentes: o gate escolhe pelo host antes do caminho (RouteForHost).
	if r.Origin != o.Origin || r.prefix() != o.prefix() || r.matchKey() != o.matchKey() {
		return false
	}
	if len(r.Methods) == 0 || len(o.Methods) == 0 {
		return true
	}
	for m := range r.Methods {
		if o.Methods[m] {
			return true
		}
	}
	return false
}

func (r *Route) specificity() int {
	if r.prefix() {
		return len(r.Match) - 3
	}
	return 100_000 + len(r.Match)
}

// device: na rota reonboard o núcleo só roda para o aparelho nativo (DPoP), que prova o cadastro como em dpop+device.
func (r *Route) device() bool {
	return r.Require == "dpop+device" || r.Require == "dpop+device+mtls" || r.Require == "reonboard"
}
func (r *Route) mtls() bool { return r.Require == "dpop+device+mtls" || r.Require == "mtls" }

// usesCert: a rota exige ou aceita o certificado do cliente (dpop-or-mtls aceita, S-0063).
func (r *Route) usesCert() bool { return r.mtls() || r.Require == "dpop-or-mtls" }

// HasMutualTLSRoute diz se alguma rota exige ou aceita o certificado do cliente.
func (c *Config) HasMutualTLSRoute() bool {
	for _, r := range c.Routes {
		if r.usesCert() {
			return true
		}
	}
	return c.defaultRoute != nil && c.defaultRoute.usesCert()
}

func (r *Route) effective(now time.Time) string {
	if r.Mode == "" || r.Mode == "enforce" || !now.Before(r.ExpiresAt) {
		return "enforce"
	}
	return r.Mode
}

// PlainHeaders é a exceção de cabeçalhos simples para um backend que não verifica o JWS (BK-X14).
type PlainHeaders struct {
	Backend, Owner   string
	SetAt, ExpiresAt time.Time
}

// Config é possessio-gate.json validado inteiro na carga (BK-X6); imutável.
type Config struct {
	Issuer            string
	AssertionLifetime time.Duration
	TokenIssuer       string
	TokenAudience     string
	JwksInline        string
	JwksURI           string
	MaxAge, Skew      time.Duration
	ProofAlgs         []string        // algoritmos DPoP aceitos, em ordem de preferência; vazio = ES384, ES256 (S-0064)
	RefuseUnseenBody  bool            // corpo que pode levar token e não foi visto inteiro: recusa também o pedido conforme
	Callers           map[string]bool // id → borda
	// CertificateSource é de onde vem o certificado do aparelho escrito pela borda confiável (S-0062): "rfc9440"
	// (padrão, Client-Cert e Client-Cert-Chain), "xfcc" (adaptador opcional para Envoy e F5 XC) ou "header" (PEM
	// url-encoded num cabeçalho próprio, edge.certificateHeader). Só uma fonte vale; as outras são descartadas.
	CertificateSource string
	XfccBy            string
	CertificateHeader string
	DefaultOrigin     string
	Challenge         *challenge.Config // sempre presente: sem bloco, nativo só sob ataque (S-0032)
	Flow              FlowConfig        // sinal de caminho aprendido (S-0030); sem bloco, off
	AppSessions       AppSessions       // dono da sessão da aplicação (S-0070); sem bloco, off
	Agents            AgentsConfig      // agentes de IA que assinam os pedidos (S-0058); sem bloco, off
	Routes            []*Route
	PlainHeaders      map[string]PlainHeaders
	Hash              string // SHA-256 do arquivo, para o log de decisão (BK-X31); com bundle do sync, + a versão
	// DeviceBindingKeys são as chaves HMAC por kid que autenticam o corpo de /v1/device-binding (BK-I43), cada uma
	// com ao menos 32 bytes. Vazio: o endpoint só aceita chamador com mTLS.
	DeviceBindingKeys map[string][]byte
	// TokenAlgs são os algoritmos de access token aceitos (token.algs); padrão RS256 e ES256.
	TokenAlgs map[string]bool
	// Conformance é o perfil de conformidade e os caminhos que ele cobre (S-0063); nil = sem perfil.
	Conformance   *Conformance
	Errors        string // formato das negativas do gate: json (padrão) ou problem (RFC 9457, BK-PD01)
	fileHashValue string
	defaultRoute  *Route
	origins       map[string]bool // origens declaradas pelas rotas (RouteForHost)
	eng           *engines        // motores desta configuração, ligados por Gate.Reload; nil = os da partida
}

// Fontes do certificado da borda (S-0062, BK-OS01..OS04).
const (
	CertSourceRFC9440 = "rfc9440"
	CertSourceXFCC    = "xfcc"
	CertSourceHeader  = "header"
)

// certificateSource fecha a fonte do certificado. Sem edge.certificateSource, a configuração antiga continua com o
// mesmo sentido: xfccBy quer dizer XFCC, certificateHeader quer dizer cabeçalho próprio, e nenhum dos dois quer dizer
// o padrão, RFC 9440. Combinação que deixaria duas fontes valendo é recusada na carga (BK-OS03).
func (c *Config) certificateSource() error {
	src := c.CertificateSource
	if src == "" {
		switch {
		case c.XfccBy != "" && c.CertificateHeader != "":
			return cerr("EDGE", "xfccBy e certificateHeader juntos: escolha edge.certificateSource")
		case c.XfccBy != "":
			src = CertSourceXFCC
		case c.CertificateHeader != "":
			src = CertSourceHeader
		default:
			src = CertSourceRFC9440
		}
	}
	switch src {
	case CertSourceRFC9440, CertSourceXFCC:
		if c.CertificateHeader != "" {
			return cerr("EDGE", "certificateHeader só vale com certificateSource header")
		}
	case CertSourceHeader:
		switch c.CertificateHeader {
		case "":
			return cerr("EDGE", "certificateSource header pede edge.certificateHeader")
		case xfccHeader, "client-cert", "client-cert-chain":
			return cerr("EDGE", "certificateHeader não pode ser um cabeçalho de outra fonte")
		}
		if strings.ContainsAny(c.CertificateHeader, " \t:\r\n") || strings.HasPrefix(c.CertificateHeader, "x-possessio-") ||
			strings.HasPrefix(c.CertificateHeader, "possessio-") {
			return cerr("EDGE", "certificateHeader inválido")
		}
	default:
		return cerr("EDGE", "certificateSource desconhecido: "+src)
	}
	if c.XfccBy != "" && src != CertSourceXFCC {
		return cerr("EDGE", "xfccBy só vale com certificateSource xfcc")
	}
	c.CertificateSource = src
	return nil
}

// CertificateHeaders são os nomes de cabeçalho de certificado de todas as fontes que esta configuração conhece.
func (c *Config) CertificateHeaders() []string {
	out := []string{"client-cert", "client-cert-chain", xfccHeader}
	if c.CertificateHeader != "" {
		out = append(out, c.CertificateHeader)
	}
	return out
}

// ActiveCertificateHeaders são os da fonte configurada, os únicos que a borda pode mandar ao gate e ao backend.
func (c *Config) ActiveCertificateHeaders() []string {
	switch c.CertificateSource {
	case CertSourceXFCC:
		return []string{xfccHeader}
	case CertSourceHeader:
		return []string{c.CertificateHeader}
	default:
		return []string{"client-cert", "client-cert-chain"}
	}
}

// ConfigError recusa a configuração inteira; Code é o motivo config.* do contrato.
type ConfigError struct{ Code, Msg string }

func (e *ConfigError) Error() string { return e.Code + ": " + e.Msg }

// ErrConfig é o alvo de errors.Is para qualquer ConfigError.
var ErrConfig = errors.New("config inválida")

func (e *ConfigError) Is(t error) bool { return t == ErrConfig }

func cerr(code, msg string) error { return &ConfigError{"config." + code, msg} }

type reader struct{ err error }

func (r *reader) obj(m map[string]any, k string, required bool) map[string]any {
	v, has := m[k]
	if (!has || v == nil) && !required {
		return nil
	}
	o, ok := v.(map[string]any)
	if !ok && r.err == nil {
		r.err = cerr("MALFORMED", "falta o objeto "+k)
	}
	return o
}

func (r *reader) list(m map[string]any, k string) []any {
	v, has := m[k]
	if !has || v == nil {
		return nil
	}
	l, ok := v.([]any)
	if !ok && r.err == nil {
		r.err = cerr("MALFORMED", k+" precisa ser lista")
	}
	return l
}

func (r *reader) str(m map[string]any, k string, required bool) string {
	v, has := m[k]
	if (!has || v == nil) && !required {
		return ""
	}
	s, ok := v.(string)
	if (!ok || s == "") && r.err == nil {
		r.err = cerr("MALFORMED", "falta o texto "+k)
	}
	return s
}

func (r *reader) num(m map[string]any, k string) (int64, bool) {
	v, has := m[k]
	if !has || v == nil {
		return 0, false
	}
	n, ok := v.(int64)
	if !ok && r.err == nil {
		r.err = cerr("MALFORMED", k+" precisa ser inteiro")
	}
	return n, ok
}

func (r *reader) instant(m map[string]any, k string) (time.Time, bool) {
	v, has := m[k]
	if !has || v == nil {
		return time.Time{}, false
	}
	s, ok := v.(string)
	t, err := time.Parse(time.RFC3339Nano, s)
	if (!ok || err != nil) && r.err == nil {
		r.err = cerr("MALFORMED", k+" precisa ser data ISO 8601")
	}
	return t, ok && err == nil
}

// ParseConfig lê e valida. now é o relógio da carga (prazos de modo e de exceção); modules são os requisitos
// atendidos por módulos registrados (dbsc, step-up).
func ParseConfig(text string, now time.Time, modules map[string]bool) (*Config, error) {
	root, err := jsonstrict.ParseObject(text)
	if err != nil {
		return nil, cerr("MALFORMED", "JSON inválido")
	}
	r := &reader{}
	c := &Config{AssertionLifetime: 30 * time.Second, MaxAge: 300 * time.Second, Skew: 60 * time.Second,
		Callers: map[string]bool{}, PlainHeaders: map[string]PlainHeaders{}, DeviceBindingKeys: map[string][]byte{}, Hash: server.Sha256B64(text)}
	c.fileHashValue = c.Hash
	g := r.obj(root, "gate", true)
	if r.err != nil {
		return nil, r.err
	}
	c.Issuer = r.str(g, "issuer", true)
	if life, ok := r.num(g, "assertionLifetimeSeconds"); ok {
		if life < 1 || life > 30 {
			return nil, cerr("ASSERTION_LIFETIME", "vida da asserção entre 1 e 30 s")
		}
		c.AssertionLifetime = time.Duration(life) * time.Second
	}
	if v, has := g["refuseUnseenBody"]; has {
		b, ok := v.(bool)
		if !ok {
			return nil, cerr("UNSEEN_BODY", "gate.refuseUnseenBody é true ou false")
		}
		c.RefuseUnseenBody = b
	}
	tok := r.obj(root, "token", true)
	if r.err != nil {
		return nil, r.err
	}
	c.TokenIssuer = r.str(tok, "issuer", true)
	c.TokenAudience = r.str(tok, "audience", true)
	if c.TokenAlgs, err = tokenAlgsFrom(r, tok); err != nil {
		return nil, err
	}
	if j, ok := tok["jwks"].(map[string]any); ok {
		c.JwksInline = encodeJwks(j)
	} else {
		c.JwksURI = r.str(tok, "jwksUri", true)
		if r.err == nil && !strings.HasPrefix(c.JwksURI, "https://") && !strings.HasPrefix(c.JwksURI, "http://") {
			return nil, cerr("MALFORMED", "jwksUri precisa ser http(s)")
		}
	}
	if dp := r.obj(root, "dpop", false); dp != nil {
		if v, ok := r.num(dp, "maxAgeSeconds"); ok {
			if v < 1 || v > int64(server.MaxProofAge/time.Second) {
				return nil, cerr("DPOP_WINDOW", fmt.Sprintf("dpop.maxAgeSeconds %d fora de 1..300 (desde a v0.1.12; o padrão é 300)", v))
			}
			c.MaxAge = time.Duration(v) * time.Second
		}
		if v, ok := r.num(dp, "skewSeconds"); ok {
			if v < 0 || v > int64(server.MaxProofSkew/time.Second) {
				return nil, cerr("DPOP_WINDOW", fmt.Sprintf("dpop.skewSeconds %d fora de 0..60 (desde a v0.1.12; o padrão é 60)", v))
			}
			c.Skew = time.Duration(v) * time.Second
		}
		// algs: lista do operador (S-0064, BK-CA03). Sem o membro, ES384 e ES256; ML-DSA-65 só entra por aqui.
		if raw, has := dp["algs"]; has {
			list, ok := raw.([]any)
			if !ok {
				return nil, cerr("DPOP_ALGS", "dpop.algs precisa ser lista")
			}
			for _, a := range list {
				s, ok := a.(string)
				if !ok {
					return nil, cerr("DPOP_ALGS", "dpop.algs só aceita nomes")
				}
				c.ProofAlgs = append(c.ProofAlgs, s)
			}
			if err := server.CheckProofAlgs(c.ProofAlgs); err != nil {
				return nil, cerr("DPOP_ALGS", err.Error())
			}
		}
	}
	for _, o := range r.list(root, "callers") {
		m, ok := o.(map[string]any)
		if !ok {
			return nil, cerr("MALFORMED", "caller inválido")
		}
		c.Callers[r.str(m, "id", true)] = m["edge"] == true
	}
	// desafio anti-robô (S-0032): sempre presente; sem bloco, nativo e só sob ataque (BK-CH01)
	if v, has := root["challenge"]; has {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, cerr("CHALLENGE", "challenge precisa ser objeto")
		}
		ch, err := challenge.ParseConfig(m)
		if err != nil {
			return nil, cerr("CHALLENGE", err.Error())
		}
		c.Challenge = &ch
	} else {
		ch, _ := challenge.ParseConfig(nil)
		c.Challenge = &ch
	}
	if c.Errors, err = parseErrors(r, root); err != nil {
		return nil, err
	}
	// sinal de caminho aprendido (S-0030): sem bloco, desligado; só off e monitor existem (BK-F40)
	if c.Flow, err = parseFlow(root); err != nil {
		return nil, err
	}
	// dono da sessão da aplicação (S-0070): sem bloco, desligado
	if c.AppSessions, err = parseAppSessions(r, root); err != nil {
		return nil, err
	}
	if e := r.obj(root, "edge", false); e != nil {
		c.XfccBy = r.str(e, "xfccBy", false)
		c.CertificateHeader = strings.ToLower(r.str(e, "certificateHeader", false))
		c.CertificateSource = r.str(e, "certificateSource", false)
	}
	if r.err != nil {
		return nil, r.err
	}
	if err := c.certificateSource(); err != nil {
		return nil, err
	}
	if c.DefaultOrigin, err = origin(r.str(root, "defaultOrigin", true)); r.err != nil {
		return nil, r.err
	} else if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, o := range r.list(root, "routes") {
		m, ok := o.(map[string]any)
		if !ok {
			return nil, cerr("MALFORMED", "rota inválida")
		}
		rt, err := route(r, m, c.DefaultOrigin, now, modules)
		if err != nil {
			return nil, err
		}
		if ids[rt.ID] || rt.ID == "default" {
			return nil, cerr("ROUTE_DUPLICATE", "rota repetida: "+rt.ID)
		}
		ids[rt.ID] = true
		for _, other := range c.Routes {
			if other.collides(rt) {
				return nil, cerr("ROUTE_AMBIGUOUS", "rotas "+other.ID+" e "+rt.ID+" casam os mesmos caminhos")
			}
		}
		c.Routes = append(c.Routes, rt)
	}
	for _, o := range r.list(root, "plainHeaders") {
		m, ok := o.(map[string]any)
		if !ok {
			return nil, cerr("PLAIN_HEADERS", "exceção inválida")
		}
		p, err := plain(m)
		if err != nil {
			return nil, err
		}
		c.PlainHeaders[p.Backend] = p
	}
	if c.DeviceBindingKeys, err = bindingKeys(r.list(root, "deviceBindingKeys")); err != nil {
		return nil, err
	}
	if c.Conformance, err = parseConformance(r, root, c.TokenAlgs); err != nil {
		return nil, err
	}
	for _, rt := range c.Routes {
		if err := c.Conformance.checkRoute(rt); err != nil {
			return nil, err
		}
	}
	if r.err != nil {
		return nil, r.err
	}
	if c.Agents, err = parseAgents(root, c.Routes); err != nil {
		return nil, err
	}
	// Empate de especificidade só existe entre origens diferentes; a origem e o id desempatam, para que a ordem do
	// arquivo nunca decida a rota de um host que nenhuma rota declara.
	sort.SliceStable(c.Routes, func(i, j int) bool {
		a, b := c.Routes[i], c.Routes[j]
		if a.specificity() != b.specificity() {
			return a.specificity() > b.specificity()
		}
		if a.Origin != b.Origin {
			return a.Origin < b.Origin
		}
		return a.ID < b.ID
	})
	c.origins = map[string]bool{}
	for _, r := range c.Routes {
		c.origins[r.Origin] = true
	}
	// a origem do perfil tem de ser de uma rota: com um erro de digitação, o host real do app, declarado, sairia do perfil
	if c.Conformance != nil && c.Conformance.Origin != "" && !c.origins[c.Conformance.Origin] {
		return nil, cerr("CONFORMANCE_ORIGIN", "conformance.origin sem rota: "+c.Conformance.Origin)
	}
	c.defaultRoute = &Route{ID: "default", Match: "/**", Origin: c.DefaultOrigin, Backend: "default", Require: "dpop", Methods: map[string]bool{}}
	return c, nil
}

func route(r *reader, m map[string]any, defaultOrigin string, now time.Time, modules map[string]bool) (*Route, error) {
	rt := &Route{ID: r.str(m, "id", true), Match: r.str(m, "match", true), Methods: map[string]bool{}}
	if r.err != nil {
		return nil, r.err
	}
	base := rt.Match
	if rt.prefix() {
		base = base[:len(base)-3]
	}
	if !strings.HasPrefix(rt.Match, "/") || strings.Contains(base, "*") {
		return nil, cerr("ROUTE_MATCH", "match inválido: "+rt.Match)
	}
	if base != "" {
		if _, ok := NormalizePath(base); !ok {
			return nil, cerr("ROUTE_MATCH", "match ambíguo: "+rt.Match)
		}
	}
	for _, x := range r.list(m, "methods") {
		s, _ := x.(string)
		rt.Methods[strings.ToUpper(s)] = true
	}
	rt.Origin = defaultOrigin
	if _, has := m["origin"]; has && m["origin"] != nil {
		o, err := origin(r.str(m, "origin", true))
		if err != nil {
			return nil, err
		}
		rt.Origin = o
	}
	rt.Backend = rt.ID
	if v, has := m["backend"]; has && v != nil {
		rt.Backend = r.str(m, "backend", true)
	}
	rt.Require = "dpop"
	if v, has := m["require"]; has && v != nil {
		rt.Require = r.str(m, "require", true)
	}
	switch rt.Require {
	case "dpop", "dpop+device", "dpop+device+mtls":
	case "mtls", "dpop-or-mtls": // S-0063: token preso ao certificado (RFC 8705), ou a um dos dois
	case "dbsc", "dbsc-or-dpop":
		if !modules["dbsc"] {
			return nil, cerr("MODULE_MISSING", "rota "+rt.ID+" exige o módulo dbsc")
		}
	case "reonboard":
		if !modules["reonboard"] {
			return nil, cerr("MODULE_MISSING", "rota "+rt.ID+" exige o módulo reonboard")
		}
	case "browser-sig":
		if !modules["browser-sig"] {
			return nil, cerr("MODULE_MISSING", "rota "+rt.ID+" exige o módulo browser-sig")
		}
	default:
		return nil, cerr("REQUIRE_UNKNOWN", "require desconhecido: "+rt.Require)
	}
	// S-0046: a assinatura do navegador também vale sobre o re-onboarding (que termina o DBSC quando há suporte)
	if v, has := m["browserSig"]; has && v != nil {
		b, ok := v.(bool)
		if !ok {
			return nil, cerr("ROUTE_BROWSER_SIG", "browserSig não é booleano na rota "+rt.ID)
		}
		if b && rt.Require != "reonboard" && rt.Require != "browser-sig" {
			return nil, cerr("ROUTE_BROWSER_SIG", "browserSig só vale em rota reonboard ou browser-sig: "+rt.ID)
		}
		if b && !modules["browser-sig"] {
			return nil, cerr("MODULE_MISSING", "rota "+rt.ID+" exige o módulo browser-sig")
		}
		rt.BrowserSig = b
	}
	if rt.Require == "browser-sig" {
		rt.BrowserSig = true
	}
	// BK-UL01: limite de corpo da aplicação, de bodylimit.Min a bodylimit.Max; fora da faixa a carga é recusada.
	if v, has := m["bodyLimit"]; has && v != nil {
		n, ok := v.(int64)
		if !ok || n < bodylimit.Min || n > bodylimit.Max {
			return nil, cerr("ROUTE_BODY_LIMIT", fmt.Sprintf("bodyLimit fora de %d..%d bytes na rota %s", bodylimit.Min, bodylimit.Max, rt.ID))
		}
		rt.BodyLimit = int(n)
	}
	for _, s := range r.list(m, "stepUp") {
		v, _ := s.(string)
		rt.StepUp = append(rt.StepUp, v)
	}
	if len(rt.StepUp) > 0 && !modules["step-up"] {
		return nil, cerr("MODULE_MISSING", "rota "+rt.ID+" exige o módulo step-up")
	}
	rt.ACR, rt.ChangedBy = r.str(m, "acr", false), r.str(m, "changedBy", false)
	if v, has := m["mode"]; has && v != nil {
		rt.Mode = r.str(m, "mode", true)
		switch rt.Mode {
		case "enforce":
		case "monitor", "off":
			rt.Owner = r.str(m, "owner", false)
			setAt, okS := r.instant(m, "setAt")
			exp, okE := r.instant(m, "expiresAt")
			if r.err != nil {
				return nil, r.err
			}
			if strings.TrimSpace(rt.Owner) == "" {
				return nil, cerr("MODE_OWNER", rt.Mode+" sem dono")
			}
			if !okS || !okE {
				return nil, cerr("MODE_EXPIRY", rt.Mode+" sem prazo")
			}
			if exp.After(setAt.Add(MaxRelax)) {
				return nil, cerr("MODE_EXPIRY", rt.Mode+" com prazo acima de 30 dias")
			}
			// o teto de 30 dias conta do relógio da carga, não de um setAt escolhido por quem escreveu o arquivo
			if setAt.After(now.Add(MaxSetAtSkew)) {
				return nil, cerr("MODE_SET_AT", "rota "+rt.ID+": setAt no futuro")
			}
			rt.ExpiresAt = exp
		default:
			return nil, cerr("MODE_UNKNOWN", "modo desconhecido na rota "+rt.ID)
		}
	}
	return rt, r.err
}

func plain(m map[string]any) (PlainHeaders, error) {
	r := &reader{}
	p := PlainHeaders{Backend: r.str(m, "backend", true), Owner: r.str(m, "owner", false)}
	ok := m["trust"] == "hop-mtls" && m["probeShowsNoVerify"] == true && m["operatorConfirmed"] == true
	var okS, okE bool
	p.SetAt, okS = r.instant(m, "setAt")
	p.ExpiresAt, okE = r.instant(m, "expiresAt")
	if r.err != nil || !ok || strings.TrimSpace(p.Owner) == "" || !okS || !okE || p.ExpiresAt.After(p.SetAt.Add(MaxPlainHeaders)) {
		return p, cerr("PLAIN_HEADERS", "exceção de cabeçalhos simples para "+p.Backend+
			" exige trust hop-mtls, prova do doctor, confirmação do operador, dono e prazo de até 90 dias")
	}
	return p, nil
}

// origin normaliza https://host[:porta], sem caminho.
func origin(o string) (string, error) {
	n, err := server.NormalizeHTU(o)
	if err != nil || !strings.HasSuffix(n, "/") || strings.Count(n, "/") != 3 {
		return "", cerr("ORIGIN", "origem inválida: "+o)
	}
	return n[:len(n)-1], nil
}

// RouteFor é a rota mais específica que casa, sem olhar o host; senão, a rota padrão (dpop, enforce).
func (c *Config) RouteFor(path, method string) *Route { return c.RouteForHost("", path, method) }

// RouteForHost escolhe pelo host e depois pelo caminho: a rota mais específica cuja origem é o host do pedido
// (:authority sem caixa, sem a porta 443). Um host que alguma rota declara nunca herda a rota de outro host: sem
// rota dele que case, vale a rota padrão (dpop, enforce). Host que nenhuma rota declara (ou vazio): a mais
// específica que casa, como antes. Duas aplicações em hosts diferentes podem usar o mesmo caminho.
func (c *Config) RouteForHost(authority, path, method string) *Route {
	var first *Route
	h := "https://" + normalHost(authority)
	declared := authority != "" && c.origins[h]
	// Com mais de uma origem declarada, um host que nenhuma rota declara não escolhe a rota de outro host: vale a
	// rota padrão (dpop, enforce), a mais estrita. Com uma origem só, a escolha segue só pelo caminho, como antes.
	if authority != "" && !declared && len(c.origins) > 1 {
		return c.defaultRoute
	}
	for _, r := range c.Routes {
		if !r.matches(path, method) {
			continue
		}
		if declared {
			if r.Origin == h {
				return r
			}
			continue
		}
		if first == nil {
			first = r
		}
	}
	if first != nil {
		return first
	}
	return c.defaultRoute
}

// EncodeJWKS escreve de volta, em JSON canônico, um valor lido pelo go/jsonstrict (o JWKS embutido de um arquivo).
func EncodeJWKS(v any) string { return encodeJwks(v) }

// normalHost é o :authority sem caixa, sem a porta 443 e sem o ponto final do nome (x.example.com. é x.example.com).
func normalHost(authority string) string {
	a := strings.TrimSuffix(strings.ToLower(authority), ":443")
	return strings.TrimSuffix(a, ".")
}

// encodeJwks reescreve o JWKS embutido como texto para o resolvedor (só strings, números e listas).
func encodeJwks(v any) string {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = server.Quote(k) + ":" + encodeJwks(x[k])
		}
		return "{" + strings.Join(parts, ",") + "}"
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = encodeJwks(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case string:
		return server.Quote(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case nil:
		return "null"
	case int64:
		return itoa(x)
	}
	return "null"
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	var b [20]byte
	i := len(b)
	for v != 0 {
		d := v % 10
		if d < 0 {
			d = -d
		}
		i--
		b[i] = byte('0' + d)
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func unreserved(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~'
}

// hexDigit devolve o valor (0..15) de um dígito hexadecimal; ok é falso para qualquer outro byte.
func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// NormalizePath recusa em vez de normalizar o que proxy e backend leriam diferente, inclusive
// escape inválido e escape de caractere não reservado (%61 é "a" para o backend, RFC 3986 §6.2.2.2; ST-115).
func NormalizePath(raw string) (string, bool) {
	if raw == "" || raw[0] != '/' {
		return "", false
	}
	p := raw
	if q := strings.IndexByte(raw, '?'); q >= 0 {
		p = raw[:q]
	}
	if len(p) > 4096 {
		return "", false
	}
	lower := strings.ToLower(p)
	for _, bad := range []string{"%2f", "%2e", "%5c", "%00", "%25", "\\", ";", "//", "#"} {
		if strings.Contains(lower, bad) {
			return "", false
		}
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x21 || p[i] > 0x7e {
			return "", false
		}
	}
	for i := 0; i < len(p); i++ {
		if p[i] != '%' {
			continue
		}
		if i+2 >= len(p) {
			return "", false
		}
		hi, hok := hexDigit(p[i+1])
		lo, lok := hexDigit(p[i+2])
		if !hok || !lok || unreserved(hi<<4|lo) {
			return "", false
		}
		i += 2
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	return p, true
}

// bindingKeys lê deviceBindingKeys: [{"kid": "...", "secret": "<base64url, ao menos 32 bytes>"}], kid único.
func bindingKeys(list []any) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, o := range list {
		m, ok := o.(map[string]any)
		if !ok {
			return nil, cerr("MALFORMED", "chave de device-binding inválida")
		}
		kid, _ := m["kid"].(string)
		secret, _ := m["secret"].(string)
		if kid == "" || secret == "" {
			return nil, cerr("MALFORMED", "chave de device-binding sem kid ou secret")
		}
		key, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(secret, "="))
		if err != nil {
			return nil, cerr("MALFORMED", "segredo de device-binding não é base64url")
		}
		if len(key) < 32 {
			return nil, cerr("MALFORMED", "segredo de device-binding com menos de 32 bytes")
		}
		if _, dup := out[kid]; dup {
			return nil, cerr("MALFORMED", "kid de device-binding repetido: "+kid)
		}
		out[kid] = key
	}
	return out, nil
}
