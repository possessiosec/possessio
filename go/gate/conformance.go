// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/rand"
	"fmt"
	"regexp"
	"strings"

	"possessiosec.com/possessio/go/server"
)

// Perfis de conformidade do servidor de recursos (S-0063). O gate faz o papel do servidor de recursos diante da
// aplicação protegida; o que é do servidor de autorização (PAR, PKCE, emissão do token) fica fora.
const (
	// ProfileFAPI2 é o FAPI 2.0 Security Profile (final, fev. 2025), §5.3.4 e §5.4.1.
	ProfileFAPI2 = "fapi2-sp"
	// ProfileOFB é o perfil de segurança do Open Finance Brasil (FAPI-BR v2.2.1), que herda do FAPI 1.0 Advanced
	// o token preso ao certificado e acrescenta PS256, x-fapi-interaction-id e vida do token de 300 a 900 s.
	ProfileOFB = "ofb-fapi-br"
)

// InteractionHeader é o x-fapi-interaction-id (FAPI 1.0 Baseline §6.2.1, FAPI-BR §5.2 item 9).
const InteractionHeader = "x-fapi-interaction-id"

// OFBMaxTokenLifetime é a vida máxima do access token no FAPI-BR (§5.1 item 11), em segundos.
const OFBMaxTokenLifetime = 900

// profileAlgs são os algoritmos de JWS aceitos por perfil (FAPI 2.0 §5.4.1 item 1; FAPI-BR §6.2).
var profileAlgs = map[string]map[string]bool{
	ProfileFAPI2: {"PS256": true, "ES256": true, "EdDSA": true},
	ProfileOFB:   {"PS256": true},
}

// profileRequires são as exigências de rota que cumprem a ligação obrigatória do token ao remetente: no FAPI 2.0,
// DPoP ou mTLS (§5.3.4 item 5); no FAPI-BR, o certificado (RFC 8705).
var profileRequires = map[string]map[string]bool{
	ProfileFAPI2: {"dpop": true, "dpop+device": true, "dpop+device+mtls": true, "mtls": true, "dpop-or-mtls": true},
	ProfileOFB:   {"mtls": true, "dpop+device+mtls": true},
}

// Conformance é o bloco "conformance" de possessio-gate.json: um perfil e os caminhos que ele cobre. O escopo é por
// caminho, não por rota, para que um bundle do sync que troque as rotas não tire um caminho do perfil (ST-880). Origin
// (opcional) limita o perfil a um host, com a regra de host do RouteForHost; sem Origin, o perfil vale em todo host.
type Conformance struct {
	Profile string
	Origin  string   // "" = todo host
	Paths   []*Route // só Match conta; prefixo /** ou caminho exato
}

// Covers diz se o pedido cai no perfil: o caminho normalizado e, com Origin, o host. Host que alguma rota declara
// (origins) só está no perfil se for a origem dele, como no RouteForHost, e o app de outro host no mesmo caminho não
// herda o perfil. Host que nenhuma rota declara, ou vazio, fica no perfil pelo caminho (falha fechada).
func (c *Conformance) Covers(origins map[string]bool, authority, path string) bool {
	if c == nil {
		return false
	}
	if c.Origin != "" && authority != "" {
		if h := "https://" + normalHost(authority); origins[h] && h != c.Origin {
			return false
		}
	}
	for _, p := range c.Paths {
		if p.matches(path, "") {
			return true
		}
	}
	return false
}

// overlaps diz se alguma rota pode servir caminho do perfil: a rota cabe inteira num caminho coberto.
func (c *Conformance) inside(rt *Route) bool {
	if c == nil || (c.Origin != "" && rt.Origin != c.Origin) {
		return false
	}
	k := rt.matchKey()
	for _, p := range c.Paths {
		pk := p.matchKey()
		if p.prefix() && (pk == "/" || k == pk || strings.HasPrefix(k, pk+"/")) {
			return true
		}
		if !p.prefix() && !rt.prefix() && k == pk {
			return true
		}
	}
	return false
}

func parseConformance(r *reader, root map[string]any, tokenAlgs map[string]bool) (*Conformance, error) {
	m := r.obj(root, "conformance", false)
	if r.err != nil || m == nil {
		return nil, r.err
	}
	c := &Conformance{Profile: r.str(m, "profile", true)}
	if r.err != nil {
		return nil, cerr("CONFORMANCE", "conformance sem profile")
	}
	if profileAlgs[c.Profile] == nil {
		return nil, cerr("CONFORMANCE", "perfil desconhecido: "+c.Profile)
	}
	if v, has := m["origin"]; has && v != nil {
		o, err := origin(r.str(m, "origin", true))
		if err != nil {
			return nil, err
		}
		c.Origin = o
	}
	for _, o := range r.list(m, "paths") {
		s, ok := o.(string)
		rt := &Route{ID: "conformance", Match: s}
		base := s
		if rt.prefix() {
			base = base[:len(base)-3]
		}
		if !ok || !strings.HasPrefix(s, "/") || strings.Contains(base, "*") {
			return nil, cerr("CONFORMANCE", fmt.Sprintf("caminho inválido: %v", o))
		}
		if base != "" {
			if _, ok := NormalizePath(base); !ok {
				return nil, cerr("CONFORMANCE", "caminho ambíguo: "+s)
			}
		}
		c.Paths = append(c.Paths, rt)
	}
	if r.err != nil {
		return nil, r.err
	}
	if len(c.Paths) == 0 {
		return nil, cerr("CONFORMANCE", "conformance sem paths")
	}
	ok := false
	for a := range tokenAlgs {
		ok = ok || profileAlgs[c.Profile][a]
	}
	if !ok {
		return nil, cerr("CONFORMANCE_ALGS", "token.algs não tem algoritmo do perfil "+c.Profile)
	}
	return c, nil
}

// checkConformanceRoute recusa, na carga e no bundle do sync, a rota que cabe num caminho do perfil e não cumpre a
// ligação obrigatória ou está em monitor ou off (FAPI 2.0 §5.3.4 é "shall": não tem modo relaxado).
func (c *Conformance) checkRoute(rt *Route) error {
	if !c.inside(rt) {
		return nil
	}
	if !profileRequires[c.Profile][rt.Require] {
		return cerr("CONFORMANCE_REQUIRE", "rota "+rt.ID+" no perfil "+c.Profile+" com require "+rt.Require)
	}
	if rt.Mode == "monitor" || rt.Mode == "off" {
		return cerr("CONFORMANCE_MODE", "rota "+rt.ID+" no perfil "+c.Profile+" em "+rt.Mode)
	}
	return nil
}

// uuidRe é a forma de UUID da RFC 9562 (antes RFC 4122), sem caixa obrigatória.
var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// newUUID gera um UUID v4.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// conformanceEntry roda no começo do pedido num caminho do perfil: a rota tem de cumprir o perfil (a rota larga, como
// a padrão, que não coube na checagem da carga), o modo é sempre enforce, e o x-fapi-interaction-id é conferido.
// Devolve a recusa, se houver.
func (g *Gate) conformanceEntry(e *eval) (Decision, bool) {
	c := e.cfg.Conformance
	e.profile = c.Profile
	e.mode = "enforce"
	ids := e.req.Headers[InteractionHeader]
	switch {
	case len(ids) > 1:
		e.interaction = newUUID()
		return g.deny(e, "fapi.INTERACTION_ID_INVALID", 400, nil), true
	case len(ids) == 1 && !uuidRe.MatchString(ids[0]):
		e.interaction = newUUID()
		return g.deny(e, "fapi.INTERACTION_ID_INVALID", 400, nil), true
	case len(ids) == 1:
		e.interaction = strings.ToLower(ids[0])
	default:
		e.interaction = newUUID()
		if c.Profile == ProfileOFB {
			return g.deny(e, "fapi.INTERACTION_ID_MISSING", 400, nil), true
		}
	}
	if !profileRequires[c.Profile][e.route.Require] {
		return g.deny(e, "fapi.ROUTE_REQUIRE", 403, nil), true
	}
	return Decision{}, false
}

// conformanceToken confere o token verificado contra o perfil: algoritmo (FAPI 2.0 §5.4.1; FAPI-BR §6.2) e, no
// FAPI-BR, a vida do token (§5.1 item 11).
func (e *eval) conformanceToken(alg string) {
	if e.profile == "" {
		return
	}
	if !profileAlgs[e.profile][alg] {
		e.fail("token.ALG_PROFILE", 401, e.invalidAccess())
		return
	}
	if e.profile == ProfileOFB {
		iat, ok1 := e.claims["iat"].(int64)
		exp, ok2 := e.claims["exp"].(int64)
		if !ok1 || !ok2 || exp-iat > OFBMaxTokenLifetime || exp <= iat {
			e.fail("token.LIFETIME_PROFILE", 401, e.invalidAccess())
		}
	}
}

// conformanceExit põe o x-fapi-interaction-id na resposta, recusada ou não, e no pedido ao backend.
func conformanceExit(e *eval, d Decision) Decision {
	if e.interaction == "" {
		return d
	}
	h := make(map[string]string, len(d.ResponseHeaders)+1)
	for k, v := range d.ResponseHeaders {
		h[k] = v
	}
	h[InteractionHeader] = e.interaction
	d.ResponseHeaders = h
	if d.Forward {
		s := make(map[string]string, len(d.Set)+1)
		for k, v := range d.Set {
			s[k] = v
		}
		s[InteractionHeader] = e.interaction
		d.Set = s
	}
	return d
}

// bearerChallenge é o desafio WWW-Authenticate do esquema Bearer com o código de erro (RFC 6750 §3), o da rota só
// de certificado (RFC 8705).
func bearerChallenge(code string) string { return `Bearer error="` + code + `"` }

// invalidAccess é o desafio do token inválido: Bearer na rota só de certificado (RFC 6750 §3), DPoP nas outras.
func (e *eval) invalidAccess() map[string]string {
	if e.route != nil && e.route.Require == "mtls" {
		return www(bearerChallenge("invalid_token"))
	}
	return www(e.cfg.wwwInvalidAccess())
}

// tokenAlgsFrom lê token.algs; ausente vale o padrão de antes (RS256, ES256).
func tokenAlgsFrom(r *reader, tok map[string]any) (map[string]bool, error) {
	l := r.list(tok, "algs")
	if l == nil {
		return server.DefaultTokenAlgs, r.err
	}
	out := map[string]bool{}
	for _, o := range l {
		s, ok := o.(string)
		if !ok || !server.TokenAlgs[s] {
			return nil, cerr("TOKEN_ALGS", fmt.Sprintf("algoritmo de token não aceito: %v", o))
		}
		out[s] = true
	}
	if len(out) == 0 {
		return nil, cerr("TOKEN_ALGS", "token.algs vazio")
	}
	return out, nil
}
