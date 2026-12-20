// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"bytes"
	_ "embed"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Páginas do Possessio na frente da aplicação legada: a pessoa cria e usa a passkey em páginas servidas pelo gate,
// com a marca do Possessio, o nome da aplicação e a cor que o administrador escolher, sem nenhuma página nova na
// aplicação. Folha de estilo e script vêm do próprio gate (CSP default-src 'self': nada inline, nada de terceiros).

//go:embed ui/ui.css
var uiCSS []byte

//go:embed ui/ui.js
var uiJS []byte

// AssetPrefix é o caminho dos arquivos das páginas (folha de estilo, tema, script e logo do cliente).
const AssetPrefix = "/.possessio/ui/"

// LegacyScriptPath é o caminho antigo do script da passkey (reonboard.md §12 item 6); serve o mesmo script.
const LegacyScriptPath = "/.possessio/passkey.js"

// CookieNext guarda, por 15 minutos, o endereço a que a pessoa volta depois da passkey. Começa com
// __Host-possessio, então nunca chega à aplicação (StripOwnCookies).
const CookieNext = "__Host-possessio-next"

const (
	maxNext     = 512
	maxLogo     = 64 << 10
	nextMaxAge  = 15 * 60
	assetMaxAge = "public, max-age=3600"
)

// Brand é a marca das páginas: cor de destaque (#rrggbb) e logo da aplicação (PNG, JPEG ou WebP, até 64 KiB).
// Sem logo, vai o símbolo do Possessio; o rodapé "Protegido pelo Possessio" vai sempre.
type Brand struct {
	Accent string
	Logo   []byte
}

var hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// logoType devolve o tipo do logo pelos primeiros bytes; SVG não é aceito (script no mesmo endereço da aplicação).
func logoType(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return "image/png"
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}):
		return "image/jpeg"
	case len(b) > 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return "image/webp"
	}
	return ""
}

func (b Brand) valid() bool {
	if b.Accent != "" && !hexColor.MatchString(b.Accent) {
		return false
	}
	return len(b.Logo) == 0 || (len(b.Logo) <= maxLogo && logoType(b.Logo) != "")
}

// symbol é o símbolo do Possessio (docs/brand), com as cores pela folha de estilo (claro e escuro).
const symbol = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="2.5 1.3 21.4 21.4" aria-hidden="true" focusable="false">` +
	`<path class="pk-b" d="M3.000 2.750 L10.000 2.750 L10.000 7.750 L15.000 5.750 L15.000 15.750 L10.000 13.750 L10.000 21.250 L3.000 21.250Z"/><path class="pk-p" d="M13.900 2.750 L13.900 5.534 L16.843 4.357 L16.981 4.310 L17.124 4.276 L17.268 4.256 L17.415 4.250 L17.561 4.259 L17.705 4.281 L17.847 4.318 L17.984 4.368 L18.116 4.432 L18.241 4.508 L18.358 4.596 L18.466 4.695 L18.564 4.803 L18.650 4.921 L18.725 5.047 L18.787 5.179 L18.836 5.317 L18.872 5.459 L18.893 5.604 L18.900 5.750 L18.900 15.750 L18.893 15.896 L18.872 16.041 L18.836 16.183 L18.787 16.321 L18.725 16.453 L18.650 16.579 L18.564 16.697 L18.466 16.805 L18.358 16.904 L18.241 16.992 L18.116 17.068 L17.984 17.132 L17.847 17.182 L17.705 17.219 L17.561 17.241 L17.415 17.250 L17.268 17.244 L17.124 17.224 L16.981 17.190 L16.843 17.143 L13.900 15.966 L13.900 18.750 L21.900 18.750 L22.047 18.743 L22.193 18.721 L22.335 18.685 L22.474 18.636 L22.607 18.573 L22.733 18.497 L22.852 18.410 L22.961 18.311 L23.060 18.202 L23.147 18.083 L23.223 17.957 L23.286 17.824 L23.335 17.685 L23.371 17.543 L23.393 17.397 L23.400 17.250 L23.400 4.250 L23.393 4.103 L23.371 3.957 L23.335 3.815 L23.286 3.676 L23.223 3.543 L23.147 3.417 L23.060 3.298 L22.961 3.189 L22.852 3.090 L22.733 3.003 L22.607 2.927 L22.474 2.864 L22.335 2.815 L22.193 2.779 L22.047 2.757 L21.900 2.750Z"/></svg>`

// isAsset diz se o caminho é um arquivo das páginas.
func isAsset(path string) bool {
	return path == LegacyScriptPath || strings.HasPrefix(path, AssetPrefix)
}

// asset serve os arquivos das páginas. Só GET e HEAD; o resto do prefixo é 404.
func (e *Engine) asset(r Request) Response {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return jsonResp(http.StatusMethodNotAllowed, `{"error":"method_not_allowed"}`)
	}
	var body []byte
	ctype := ""
	switch r.Path {
	case AssetPrefix + "ui.css":
		body, ctype = uiCSS, "text/css; charset=utf-8"
	case AssetPrefix + "theme.css":
		accent := e.cfg.Brand.Accent
		if accent == "" {
			accent = "#9d4b97"
		}
		body, ctype = []byte(":root{--pk-accent:"+strings.ToLower(accent)+"}\n"), "text/css; charset=utf-8"
	case AssetPrefix + "ui.js", LegacyScriptPath:
		body, ctype = uiJS, "text/javascript; charset=utf-8"
	case AssetPrefix + "logo":
		if len(e.cfg.Brand.Logo) == 0 {
			return jsonResp(http.StatusNotFound, `{"error":"not_found"}`)
		}
		body, ctype = e.cfg.Brand.Logo, logoType(e.cfg.Brand.Logo)
	default:
		return jsonResp(http.StatusNotFound, `{"error":"not_found"}`)
	}
	h := http.Header{}
	h.Set("Content-Type", ctype)
	h.Set("Cache-Control", assetMaxAge)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if r.Method == http.MethodHead {
		body = nil
	}
	return Response{Status: http.StatusOK, Header: h, Body: body}
}

// view é uma página: título, texto de abertura, corpo (HTML montado aqui, com tudo de fora já escapado), o fluxo do
// script, o endereço de volta, atributos extras e as chaves dos textos que o script usa.
type view struct {
	title, lead, body, flow, next string
	attrs                         map[string]string
	texts                         []string
}

// page monta a página com a marca. Todo texto de fora (nome da aplicação, textos do catálogo, endereço de volta)
// vai escapado; nenhum estilo, script ou manipulador inline.
func (e *Engine) page(lang string, v view) []byte {
	var b strings.Builder
	esc := html.EscapeString
	app := esc(e.cfg.AppName)
	b.WriteString(`<!doctype html><html lang="` + esc(lang) + `"><head><meta charset="utf-8">`)
	b.WriteString(`<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow">`)
	b.WriteString(`<meta name="referrer" content="same-origin"><title>` + esc(v.title) + ` · ` + app + `</title>`)
	b.WriteString(`<link rel="stylesheet" href="` + AssetPrefix + `ui.css"><link rel="stylesheet" href="` + AssetPrefix + `theme.css">`)
	if v.flow != "" {
		b.WriteString(`<script src="` + AssetPrefix + `ui.js" defer></script>`)
	}
	b.WriteString(`</head><body><main class="pk-card" id="pk"`)
	if v.flow != "" {
		b.WriteString(` data-flow="` + esc(v.flow) + `"`)
	}
	if v.next != "" {
		b.WriteString(` data-next="` + esc(v.next) + `"`)
	}
	keys := make([]string, 0, len(v.attrs))
	for k := range v.attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(` data-` + k + `="` + esc(v.attrs[k]) + `"`)
	}
	for _, k := range v.texts {
		b.WriteString(` data-t-` + k + `="` + esc(e.text(lang, k)) + `"`)
	}
	b.WriteString(`><header class="pk-brand">`)
	if len(e.cfg.Brand.Logo) > 0 {
		b.WriteString(`<img src="` + AssetPrefix + `logo" alt="">`)
	} else {
		b.WriteString(symbol)
	}
	b.WriteString(`<span class="pk-app">` + app + `</span></header>`)
	b.WriteString(`<h1>` + esc(v.title) + `</h1>`)
	if v.lead != "" {
		b.WriteString(`<p class="pk-lead">` + esc(v.lead) + `</p>`)
	}
	b.WriteString(v.body)
	b.WriteString(`<p class="pk-msg" id="pk-msg" role="status" aria-live="polite"></p>`)
	if v.flow != "" && v.flow != "checking" {
		b.WriteString(`<noscript><p class="pk-noscript">` + esc(e.text(lang, "noscript")) + `</p></noscript>`)
	}
	b.WriteString(`<footer class="pk-foot">` + symbol + `<span>` + esc(e.text(lang, "protected")) + `</span></footer>`)
	b.WriteString(`</main></body></html>`)
	return []byte(b.String())
}

// text devolve o texto da chave no idioma, com {app} e {address} preenchidos.
func (e *Engine) text(lang, key string) string {
	s, ok := uiText[lang][key]
	if !ok {
		s = uiText["en"][key]
	}
	return strings.NewReplacer("{app}", e.cfg.AppName, "{address}", e.cfg.OfficialAddress).Replace(s)
}

// safeNext aceita só caminho relativo da própria origem, fora de /.possessio/, sem controle e com tamanho limitado.
func safeNext(s string) bool {
	if s == "" || len(s) > maxNext || s[0] != '/' || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") ||
		strings.HasPrefix(s, "/.possessio/") || strings.HasPrefix(s, "/.possessio?") || s == "/.possessio" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] == 0x7f || s[i] == '\\' {
			return false
		}
	}
	return true
}

// navigation diz se o pedido é a navegação de uma página (Fetch Metadata), não uma chamada de API.
func navigation(r Request) bool {
	return r.Header.Get("Sec-Fetch-Mode") == "navigate" && !wantsJSON(r)
}

// rememberNext grava no navegador o endereço que pediu a passkey, só numa navegação GET por caminho seguro.
func rememberNext(r Request, h http.Header) {
	if r.Method != http.MethodGet || !navigation(r) {
		return
	}
	n := r.Path
	if r.RawQuery != "" {
		n += "?" + r.RawQuery
	}
	if !safeNext(n) {
		return
	}
	h.Add("Set-Cookie", setCookie(CookieNext, url.QueryEscape(n), nextMaxAge))
}

// nextOf lê o endereço de volta do cookie; "/" se não houver um seguro.
func nextOf(r Request) string {
	v, ok := cookie(r.Header, CookieNext)
	if !ok {
		return "/"
	}
	n, err := url.QueryUnescape(v)
	if err != nil || !safeNext(n) {
		return "/"
	}
	return n
}

// refererNext devolve caminho e query do Referer quando ele é de uma das origens da aplicação; senão "/".
func (e *Engine) refererNext(r Request) string {
	u, err := url.Parse(r.Header.Get("Referer"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "/"
	}
	origin := u.Scheme + "://" + u.Host
	for _, o := range e.cfg.Origins {
		if strings.EqualFold(o, origin) {
			n := u.EscapedPath()
			if u.RawQuery != "" {
				n += "?" + u.RawQuery
			}
			if safeNext(n) {
				return n
			}
		}
	}
	return "/"
}

// loginAttrs leva ao script o nome e o formato do campo de login (reverificação).
func (e *Engine) loginAttrs() map[string]string {
	f := e.cfg.LoginField.Format
	if f == "" {
		f = FormatForm
	}
	return map[string]string{"login-field": e.cfg.LoginField.Name, "login-format": f}
}

// ---- páginas ----

func (e *Engine) btn(lang, key string) string { return html.EscapeString(e.text(lang, key)) }

// checkingPage é a primeira página: só pede ao navegador o registro do DBSC e segue sozinha (sem formulário).
func (e *Engine) checkingPage(lang, cont string) []byte {
	return e.page(lang, view{title: e.text(lang, "titleChecking"), lead: e.text(lang, "checking"), flow: "checking",
		body: `<div class="pk-spin" aria-hidden="true"></div><a class="pk-button" id="pk-continue" href="` + html.EscapeString(cont) + `">` +
			e.btn(lang, "continue") + `</a>`})
}

// loginPage pede o login e a senha atuais da aplicação; os nomes dos campos são os da aplicação legada.
func (e *Engine) loginPage(lang string) []byte { return e.loginPageWith(lang, "") }

// loginPageWith é a loginPage com um aviso (login ou senha recusados no cadastro por senha).
func (e *Engine) loginPageWith(lang, warn string) []byte {
	alert := ""
	if warn != "" {
		alert = `<p class="pk-msg" data-kind="bad" role="alert">` + html.EscapeString(warn) + `</p>`
	}
	return e.page(lang, view{title: e.text(lang, "titleOnboard"), lead: e.text(lang, "form"),
		body: alert + `<form method="post" action="` + OnboardPrefix + `/login"><label>` + e.btn(lang, "login") +
			`<input name="` + html.EscapeString(e.cfg.LoginField.Name) + `" autocomplete="username" autocapitalize="none" spellcheck="false" required></label><label>` +
			e.btn(lang, "fieldWord") + `<input name="` + html.EscapeString(e.passwordField()) + `" type="password" autocomplete="current-password" required></label>` +
			`<button type="submit">` + e.btn(lang, "continue") + `</button></form>`})
}

// codePage é a resposta uniforme do passo de credenciais: o código do e-mail e a criação da passkey pelo script.
func (e *Engine) codePage(r Request) []byte {
	l := e.lang(r)
	return e.page(l, view{title: e.text(l, "titleCode"), lead: e.text(l, "sent"), flow: "onboard-code", next: nextOf(r),
		texts: []string{"working", "created", "quarantined", "held", "errcode", "ended", "failed", "cancelled", "exists", "network", "unsupported", "continue"},
		body: `<form id="pk-code-form" method="post" action="` + OnboardPrefix + `/code"><label>` + e.btn(l, "code") +
			`<input name="code" inputmode="numeric" autocomplete="one-time-code" required></label>` +
			`<button type="submit">` + e.btn(l, "btnCreate") + `</button></form>`})
}

// createPage, no cadastro por senha: login provado, um toque cria a passkey neste aparelho (o navegador exige o
// gesto da pessoa para abrir a criação).
func (e *Engine) createPage(r Request, p *preSession) []byte {
	l := e.lang(r)
	next := p.next
	if !safeNext(next) {
		next = nextOf(r)
	}
	return e.page(l, view{title: e.text(l, "titleOnboard"), lead: e.text(l, "createLead"), flow: "onboard-create", next: next,
		texts: []string{"working", "created", "quarantined", "held", "ended", "failed", "cancelled", "exists", "network", "unsupported", "continue"},
		body:  `<div class="pk-step"><button type="button" id="pk-create">` + e.btn(l, "btnCreate") + `</button></div>`})
}

// offerPage oferece a passkey depois do login legado em normal (BK-O20); "agora não" volta para onde a aplicação ia.
func (e *Engine) offerPage(r Request) []byte {
	l := e.lang(r)
	next := "/"
	e.mu.Lock()
	if app, ok := cookie(r.Header, e.cfg.SessionCookie); ok {
		if off := e.early[HashID("app", []byte(app))]; off != nil && safeNext(off.next) {
			next = off.next
		}
	}
	e.mu.Unlock()
	return e.page(l, view{title: e.text(l, "titleOffer"), lead: e.text(l, "offer"),
		body: `<form method="post" action="` + OnboardPrefix + `/early"><button type="submit">` + e.btn(l, "btnYes") + `</button></form>` +
			`<a class="pk-alt" href="` + html.EscapeString(next) + `">` + e.btn(l, "btnNotNow") + `</a>`})
}

// signInPage é a entrada com a passkey; quem ainda não tem uma vai à criação.
func (e *Engine) signInPage(r Request) []byte {
	l := e.lang(r)
	return e.page(l, view{title: e.text(l, "titleSignIn"), lead: e.text(l, "signin"), flow: "signin", next: nextOf(r), attrs: e.loginAttrs(),
		texts: []string{"working", "signedin", "held", "failed", "cancelled", "network", "unsupported", "errcode", "ended",
			"reverify", "login", "sent", "code", "confirm"},
		body: `<div class="pk-step"><button type="button" id="pk-go">` + e.btn(l, "btnSignIn") + `</button></div>` +
			`<a class="pk-alt" href="` + OnboardPrefix + `">` + e.btn(l, "noKeyYet") + `</a>`})
}

// linkPage: o login legado de outra conta numa sessão de passkey espera o código do e-mail dessa conta (BK-O52).
func (e *Engine) linkPage(r Request) []byte {
	l := e.lang(r)
	return e.page(l, view{title: e.text(l, "titleLink"), lead: e.text(l, "linkLead"), flow: "link", next: e.refererNext(r),
		texts: []string{"sent", "code", "confirm", "errcode", "failed", "network", "linked", "continue"}})
}

// unknownLoginPage recusa a entrada por um ponto de autenticação que não dá para cruzar com a passkey.
func (e *Engine) unknownLoginPage(r Request) []byte {
	l := e.lang(r)
	return e.page(l, view{title: e.text(l, "titleUnknown"), lead: e.text(l, "unknownLead")})
}
