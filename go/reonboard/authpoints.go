// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"context"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Pontos de autenticação da aplicação legada. A passkey só protege se todo login passar pelo cruzamento: a conta
// digitada tem de ser uma que aquela passkey (e aquele aparelho) pode usar (BK-O52, BK-O67). O administrador declara
// o login principal (LoginPath) e os outros (LoginPoints); o motor também acha sozinho os que ficaram de fora: todo
// POST, PUT ou PATCH com campo de senha num caminho não declarado. Em paranoia e com o aparelho preso (ou com
// UnknownLogin enforce), o achado é cruzado como um login declarado quando dá para ler a conta, e recusado quando não
// dá; em normal só fica registrado para o administrador declarar.

// LoginPoint é outro ponto de login da aplicação: caminho (POST) e campo do identificador.
type LoginPoint struct {
	Path  string
	Field LoginField
}

// Valores de Config.UnknownLogin.
const (
	UnknownAuto    = ""
	UnknownMonitor = "monitor"
	UnknownEnforce = "enforce"
	UnknownOff     = "off"
)

// maxAuthPoints limita os caminhos guardados: quem manda senha a caminhos inventados não enche a memória.
const maxAuthPoints = 256

// AuthPoint é um ponto de autenticação visto: declarado ou achado pelo motor.
type AuthPoint struct {
	Path, Method string
	Format       string // form ou json
	LoginField   string // campo da conta achado ("" = não deu para ler a conta)
	Declared     bool
	Seen         int
	First, Last  time.Time
}

func validUnknownLogin(s string) bool {
	switch s {
	case UnknownAuto, UnknownMonitor, UnknownEnforce, UnknownOff:
		return true
	}
	return false
}

func (f LoginField) validFormat() bool {
	return f.Format == "" || f.Format == FormatForm || f.Format == FormatJSON
}

// fieldName aceita nomes de campo comuns (até 64 bytes, sem espaço, aspas nem separadores do formulário).
func fieldName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_-.[]:@$", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

func (e *Engine) passwordField() string {
	if e.cfg.PasswordField != "" {
		return e.cfg.PasswordField
	}
	return "password"
}

// loginPoint devolve o campo do ponto de login declarado (além do principal) para o POST nesse caminho.
func (e *Engine) loginPoint(method, path string) (LoginField, bool) {
	if method != http.MethodPost {
		return LoginField{}, false
	}
	for _, lp := range e.cfg.LoginPoints {
		if lp.Path == path {
			return lp.Field, true
		}
	}
	return LoginField{}, false
}

// candidate é o que detectLogin achou num pedido com senha.
type candidate struct {
	format, login string // login: nome do campo da conta, "" quando ausente ou ambíguo
}

// normField reduz o nome do campo para comparar: caixa baixa, último segmento de user[email], sem separadores.
func normField(k string) string {
	k = strings.ToLower(k)
	if i := strings.LastIndexByte(k, '['); i >= 0 && strings.HasSuffix(k, "]") {
		k = k[i+1 : len(k)-1]
	}
	return strings.Map(func(r rune) rune {
		switch r {
		case '_', '-', '.', ' ', ':':
			return -1
		}
		return r
	}, k)
}

func isPasswordField(k string) bool {
	n := normField(k)
	switch n {
	case "pass", "pwd", "pw", "senha", "clave", "contrasena", "contraseña", "passcode", "passphrase", "密码":
		return true
	}
	return strings.Contains(n, "password") || strings.Contains(n, "passwd") || strings.HasPrefix(n, "senha") || strings.HasSuffix(n, "senha")
}

func isLoginField(k string) bool {
	n := normField(k)
	switch n {
	case "user", "login", "email", "mail", "emailaddress", "usuario", "usuário", "userid", "loginid", "logon", "account",
		"conta", "cpf", "cnpj", "identifier", "uid", "matricula", "matrícula", "principal":
		return true
	}
	return strings.HasSuffix(n, "username") || strings.HasSuffix(n, "login") || strings.HasSuffix(n, "email")
}

// detectLogin acha um pedido de autenticação: POST, PUT ou PATCH com campo de senha no corpo (formulário ou JSON,
// só o primeiro nível). Devolve o formato e o campo da conta quando há exatamente um com valor.
func detectLogin(r Request) (candidate, bool) {
	if (r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch) || len(r.Body) == 0 {
		return candidate{}, false
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return candidate{}, false
	}
	values := map[string][]string{}
	format := ""
	switch mt {
	case "application/x-www-form-urlencoded":
		v, err := url.ParseQuery(string(r.Body))
		if err != nil {
			return candidate{}, false
		}
		values, format = v, FormatForm
	case "application/json":
		obj, err := jsonstrict.ParseObject(string(r.Body))
		if err != nil {
			return candidate{}, false
		}
		for k, v := range obj {
			if s, ok := v.(string); ok {
				values[k] = []string{s}
			} else {
				values[k] = nil
			}
		}
		format = FormatJSON
	default:
		return candidate{}, false
	}
	pw := false
	for k := range values {
		if isPasswordField(k) {
			pw = true
			break
		}
	}
	if !pw {
		return candidate{}, false
	}
	var found []string
	for k, v := range values {
		if fieldName(k) && isLoginField(k) && !isPasswordField(k) && len(v) == 1 && strings.TrimSpace(v[0]) != "" {
			found = append(found, k)
		}
	}
	c := candidate{format: format}
	if len(found) == 1 {
		c.login = found[0]
	}
	return c, true
}

// noteAuthPoint registra o ponto (sem query, até 200 bytes). O primeiro registro de um ponto achado vai à auditoria.
func (e *Engine) noteAuthPoint(r Request, f LoginField, declared bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.noteAuthPointLocked(r.Method, r.Path, f.Format, f.Name, declared)
}

func (e *Engine) noteAuthPointLocked(method, path, format, login string, declared bool) {
	if len(path) > 200 {
		path = path[:200]
	}
	if format == "" {
		format = FormatForm
	}
	now := e.d.Clock.Now()
	key := method + " " + path
	p := e.authPoints[key]
	if p == nil {
		if len(e.authPoints) >= maxAuthPoints {
			e.authOverflow++
			e.count("auth_point_overflow")
			return
		}
		p = &AuthPoint{Path: path, Method: method, Format: format, LoginField: login, Declared: declared, First: now}
		e.authPoints[key] = p
		if !declared {
			e.count("auth_point_found")
			e.d.Sink.Audit("auth_point_found", map[string]string{"method": method, "path": path, "format": format,
				"login_field": login})
		}
	}
	p.Seen++
	p.Last = now
}

// AuthPoints devolve os pontos de autenticação vistos, declarados e achados, em ordem de caminho.
func (e *Engine) AuthPoints() []AuthPoint {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]AuthPoint, 0, len(e.authPoints))
	for _, p := range e.authPoints {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// unknownLogin decide o pedido com senha num caminho não declarado (já registrado por Handle).
func (e *Engine) unknownLogin(ctx context.Context, r Request, c candidate) Response {
	e.mu.Lock()
	enforce := e.cfg.UnknownLogin == UnknownEnforce || (e.cfg.UnknownLogin == UnknownAuto && (e.posture.Paranoid() || e.locked()))
	if !enforce {
		e.count("auth_point_monitor")
		e.mu.Unlock()
		return e.protected(ctx, r)
	}
	if c.login != "" {
		// dá para ler a conta: cruza com a passkey como o login declarado, com a mesma canonicalização
		e.count("auth_point_crossed")
		e.mu.Unlock()
		f := LoginField{Name: c.login, Format: c.format, Fold: e.cfg.LoginField.Fold, Trim: e.cfg.LoginField.Trim}
		return e.legacyLogin(ctx, r, f)
	}
	// sem conta legível (troca de senha, confirmação): só passa a sessão da aplicação já presa a esta sessão de passkey
	s, _ := e.session(r)
	linked := false
	if app, ok := cookie(r.Header, e.cfg.SessionCookie); ok && s != nil {
		if l := e.links[HashID("app", []byte(app))]; l != nil && l.pk == s.id {
			linked = true
		}
	}
	if linked {
		e.count("auth_point_bound")
		e.mu.Unlock()
		return e.protected(ctx, r)
	}
	e.count("auth_point_refused")
	e.d.Sink.Audit("auth_point_refused", map[string]string{"method": r.Method, "path": r.Path})
	e.mu.Unlock()
	if navigation(r) {
		return htmlResp(http.StatusForbidden, e.unknownLoginPage(r))
	}
	return jsonResp(http.StatusForbidden, `{"error":"login_unverifiable"}`)
}

// appLoginBody devolve o corpo do login como a aplicação espera. A página do Possessio manda formulário com os nomes
// de campo da aplicação; se o login da aplicação é JSON, o formulário (um valor por campo) vira o objeto JSON com o
// login e a senha. Qualquer outro corpo segue como veio.
func (e *Engine) appLoginBody(r Request) (string, []byte) {
	ctype := r.Header.Get("Content-Type")
	if e.cfg.LoginField.Format != FormatJSON {
		return ctype, r.Body
	}
	mt, _, err := mime.ParseMediaType(ctype)
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return ctype, r.Body
	}
	v, err := url.ParseQuery(string(r.Body))
	lf, pf := e.cfg.LoginField.Name, e.passwordField()
	if err != nil || len(v[lf]) != 1 || len(v[pf]) != 1 || len(v) != 2 {
		return ctype, r.Body // Extract recusa: resposta uniforme
	}
	// json.Marshal de cada texto: aspas, barras e controles do login e da senha não saem do valor (go/unsafe-quoting)
	body := []byte{'{'}
	for i, kv := range [][2]string{{lf, v[lf][0]}, {pf, v[pf][0]}} {
		if i > 0 {
			body = append(body, ',')
		}
		k, _ := json.Marshal(kv[0])
		val, _ := json.Marshal(kv[1])
		body = append(append(append(body, k...), ':'), val...)
	}
	return "application/json", append(body, '}')
}
