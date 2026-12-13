// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package dbsc

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"possessiosec.com/possessio/go/gate"
)

// GateModule atende o requisito de rota dbsc (e dbsc-or-dpop sem DPoP) no gate: a sessão vinculada só passa com
// o cookie curto válido dela; o cookie longo sozinho nunca basta (BK-D3). Sessão registrada conta como vínculo para
// o anti-downgrade (BK-X3): nenhum modo deixa passar uma sessão vinculada sem a prova.
type GateModule struct {
	Server    *Server
	AppCookie string // nome do cookie de sessão longo do app
}

// Requirement é "dbsc".
func (GateModule) Requirement() string { return "dbsc" }

// Motivos tipados que o módulo devolve ao gate.
const (
	ReasonNoSession       = "dbsc.NO_SESSION"
	ReasonRefreshRequired = "dbsc.REFRESH_REQUIRED"
	ReasonRevoked         = "dbsc.REVOKED"
	ReasonCookie          = "dbsc.COOKIE_AMBIGUOUS"
)

func unavailable(err error) error { return fmt.Errorf("%w: dbsc: %v", gate.ErrUnavailable, err) }

// ValidateInput recusa credenciais ambíguas sem depender do cadastro nem do modo da rota.
func (m GateModule) ValidateInput(headers map[string][]string) gate.ModuleResult {
	if _, _, err := cookies(headers["cookie"], m.AppCookie, m.Server.CookieName()); err != nil {
		return gate.Denied(ReasonCookie, 401)
	}
	return gate.Passed()
}

// Bound consulta o vínculo só depois de identificar um único cookie de aplicação.
func (m GateModule) Bound(ctx *gate.Context) (bool, error) {
	app, _, err := cookies(ctx.Request.Headers["cookie"], m.AppCookie, m.Server.CookieName())
	if err != nil {
		return false, err
	}
	if app == "" {
		return false, nil
	}
	// O backend pode ler o valor percent-decodificado (PHP, Express): qualquer leitura que ache uma sessão
	// vinculada torna o pedido vinculado.
	for _, v := range cookieValueReadings(app) {
		_, linked, err := m.Server.sessions.FindByLinkedRef(LinkRef(v))
		if err != nil {
			return false, unavailable(err)
		}
		if linked {
			return true, nil
		}
	}
	return false, nil
}

// cookieValueReadings: o valor como veio e como os backends que decodificam o leem.
func cookieValueReadings(v string) []string {
	out := []string{v}
	if d, err := url.QueryUnescape(v); err == nil && d != v {
		out = append(out, d)
	}
	if d, err := url.PathUnescape(v); err == nil && d != v && d != out[len(out)-1] {
		out = append(out, d)
	}
	return out
}

// Evaluate confere a sessão; o refresh pendente volta como desafio com o Secure-Session-Challenge.
func (m GateModule) Evaluate(ctx *gate.Context) (gate.ModuleResult, error) {
	app, bound, err := cookies(ctx.Request.Headers["cookie"], m.AppCookie, m.Server.CookieName())
	if err != nil {
		return gate.Denied(ReasonCookie, 401), nil
	}
	a, err := m.Server.Authorize(app, bound)
	if err != nil {
		return gate.ModuleResult{}, unavailable(err)
	}
	switch a.Status {
	case Authorized:
		return gate.Passed(), nil
	case RefreshRequired:
		ch, err := m.Server.OfferRefresh(a.Session.ID)
		var de *Error
		if errors.As(err, &de) {
			return gate.Denied(ReasonRevoked, 401), nil
		}
		if err != nil {
			return gate.ModuleResult{}, unavailable(err)
		}
		return gate.ChallengeResult(ReasonRefreshRequired, map[string]string{
			strings.ToLower(WireChallengeHeader): ChallengeHeaderValue(ch, a.Session.ID)}), nil
	case RevokedS:
		return gate.Denied(ReasonRevoked, 401), nil
	}
	return gate.Denied(ReasonNoSession, 401), nil
}

var errCookie = errors.New("credencial de sessão ambígua ou ilegível")

// cookies lê apenas os nomes reconhecidos. A presença inválida nunca vira ausência: o nome escrito com outra caixa
// ou percent-codificado (que alguns backends leem como o mesmo cookie), o cookie repetido e o valor que uma borda
// juntou com vírgula contam como ambíguos. Cookies de outros nomes, com ou sem vírgula, não interessam.
func cookies(headers []string, appName, boundName string) (app, bound string, err error) {
	seen := make(map[string]bool, 2)
	// PHP troca ".", espaço e o primeiro "[" sem par por "_" no nome do cookie.
	php := strings.NewReplacer(".", "_", " ", "_", "[", "_")
	like := func(name string) bool {
		n := strings.TrimSpace(name)
		if dec, derr := url.PathUnescape(n); derr == nil {
			n = dec
		}
		for _, want := range []string{appName, boundName} {
			if strings.EqualFold(n, want) || strings.EqualFold(php.Replace(n), php.Replace(want)) {
				return true
			}
		}
		return false
	}
	for _, h := range headers {
		for _, part := range strings.Split(h, ";") {
			part = strings.TrimSpace(part)
			name, _, pair := strings.Cut(part, "=")
			name = strings.TrimSpace(name)
			if strings.ContainsRune(part, ',') {
				for _, sub := range strings.Split(part, ",") {
					n, _, _ := strings.Cut(sub, "=")
					if like(n) {
						return "", "", errCookie
					}
				}
				continue
			}
			if name != appName && name != boundName {
				if like(name) {
					return "", "", errCookie
				}
				continue
			}
			if !pair || seen[name] {
				return "", "", errCookie
			}
			parsed, err := http.ParseCookie(part)
			if err != nil || len(parsed) != 1 || parsed[0].Name != name {
				return "", "", errCookie
			}
			seen[name] = true
			if name == appName {
				app = parsed[0].Value
			} else {
				bound = parsed[0].Value
			}
		}
	}
	return app, bound, nil
}
