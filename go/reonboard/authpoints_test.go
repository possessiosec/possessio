// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/jsonstrict"
)

// otherLogins é a aplicação do contrato com mais pontos de login: /api/login (JSON, campo email) e /m/entrar
// (formulário, campo usuario e senha). Os dois criam a sessão como o /login.
type otherLogins struct{ app *legacyApp }

func (o otherLogins) Do(ctx context.Context, r Request) (Response, error) {
	if r.Method == http.MethodPost && (r.Path == "/api/login" || r.Path == "/m/entrar") {
		var user, pw string
		if r.Path == "/api/login" {
			obj, err := jsonstrict.ParseObject(string(r.Body))
			if err == nil {
				user, _ = obj["email"].(string)
				pw, _ = obj["password"].(string)
			}
		} else {
			v, _ := url.ParseQuery(string(r.Body))
			user, pw = v.Get("usuario"), v.Get("senha")
		}
		f := url.Values{"username": {user}, "password": {pw}}
		r = Request{Method: http.MethodPost, Path: "/login", Header: http.Header{}, Body: []byte(f.Encode())}
	}
	return o.app.Do(ctx, r)
}

func authWorld(t *testing.T, change func(*Config)) *world {
	w := loadWorld(t)
	w.withConfig(t, func(c *Config) {})
	w.eng.d.Upstream = otherLogins{app: w.app}
	if change != nil {
		w.withConfig(t, change)
	}
	return w
}

// groupPolicy deixa a mesma passkey usar alicemartins e brunocosta, com a outra conta confirmada pelo código (OT-23).
var groupPolicy = st("op", "policy", "kind", "many_to_many", "maxAccounts", 3.0, "group", []any{"alicemartins", "brunocosta"},
	"signers", []any{map[string]any{"role": "control", "kid": "kid-control"}, map[string]any{"role": "local", "kid": "kid-local"}}, "expect", st("ok", true))

var onboardAlice = st("op", "onboard", "browser", "b1", "login", "alicemartins", "authenticator", "A", "expect", st("result", "active"))

var passkeyB1 = st("op", "passkey", "browser", "b1", "authenticator", "A", "expect", st("status", 200.0, "session", true))

func apiLogin(login, pw string) []byte {
	return []byte(`{"email":"` + login + `","password":"` + pw + `"}`)
}

func TestDetectLogin(t *testing.T) {
	cases := []struct {
		method, ct, body string
		ok               bool
		login            string
	}{
		{"POST", ctForm, "email=a%40x&password=1", true, "email"},
		{"POST", ctForm, "user%5Bemail%5D=a&user%5Bpassword%5D=1", true, "user[email]"},
		{"POST", ctForm, "j_username=a&j_password=1", true, "j_username"},
		{"POST", ctForm, "usuario=a&senha=1", true, "usuario"},
		{"PUT", "application/json", `{"login":"a","pwd":"1"}`, true, "login"},
		{"POST", "application/json", `{"current_password":"1","new_password":"2"}`, true, ""},
		{"POST", ctForm, "email=a&username=b&password=1", true, ""}, // duas contas: ambíguo
		{"POST", ctForm, "email=&password=1", true, ""},
		{"POST", ctForm, "q=password", false, ""},
		{"POST", ctForm, "email=a&comment=x", false, ""},
		{"GET", ctForm, "email=a&password=1", false, ""},
		{"POST", "text/plain", "email=a&password=1", false, ""},
		{"POST", "application/json", `{"email":"a","password":`, false, ""},
	}
	for _, c := range cases {
		h := http.Header{}
		h.Set("Content-Type", c.ct)
		got, ok := detectLogin(Request{Method: c.method, Header: h, Body: []byte(c.body)})
		if ok != c.ok || got.login != c.login {
			t.Errorf("%s %s %q: ok=%v login=%q", c.method, c.ct, c.body, ok, got.login)
		}
	}
}

func TestUnknownLoginOnlyRecordedInNormal(t *testing.T) {
	w := authWorld(t, nil)
	r := w.do("b1", "POST", "/api/login", apiLogin("alicemartins", "alicemartins-pw"), "application/json", map[string]any{"accept": "json"})
	if !r.Forwarded || r.Status >= 400 {
		t.Fatalf("normal recusou: %d %s", r.Status, r.Body)
	}
	pts := w.eng.AuthPoints()
	if len(pts) != 1 || pts[0].Path != "/api/login" || pts[0].Declared || pts[0].LoginField != "email" || pts[0].Format != FormatJSON || pts[0].Seen != 1 {
		t.Fatalf("%+v", pts)
	}
	if !strings.Contains(strings.Join(w.sink.audit, "\n"), "auth_point_found") || w.eng.Metrics()["auth_point_monitor"] != 1 {
		t.Fatalf("sem registro: %v %v", w.sink.audit, w.eng.Metrics())
	}
	// visto de novo: conta, não audita de novo
	w.do("b1", "POST", "/api/login", apiLogin("alicemartins", "alicemartins-pw"), "application/json", map[string]any{"accept": "json"})
	if n := strings.Count(strings.Join(w.sink.audit, "\n"), "auth_point_found"); n != 1 || w.eng.AuthPoints()[0].Seen != 2 {
		t.Fatalf("auditou %d vezes", n)
	}
}

func TestUnknownLoginCrossedWithThePasskeyInParanoia(t *testing.T) {
	w := authWorld(t, nil)
	w.run(groupPolicy, paranoiaStep, onboardAlice)
	// sem sessão de passkey: vai à passkey, nada chega à aplicação
	calls := w.app.calls
	r := w.do("b1", "POST", "/api/login", apiLogin("alicemartins", "alicemartins-pw"), "application/json", map[string]any{"accept": "json"})
	if r.Status != 401 || r.Forwarded || w.app.calls != calls {
		t.Fatalf("sem passkey: %d forwarded=%v", r.Status, r.Forwarded)
	}
	w.run(passkeyB1)
	// a mesma conta da passkey entra pelo ponto achado, e a sessão fica presa à passkey
	r = w.do("b1", "POST", "/api/login", apiLogin("alicemartins", "alicemartins-pw"), "application/json", map[string]any{"accept": "json"})
	if !r.Forwarded || r.Status != 302 {
		t.Fatalf("mesma conta: %d %s", r.Status, r.Body)
	}
	if r := w.do("b1", "GET", "/conta", nil, "", nil); !r.Forwarded {
		t.Fatalf("sessão presa recusada: %d", r.Status)
	}
	// outra conta na mesma passkey: o cruzamento pede o código da outra conta, como no login principal
	r = w.do("b1", "POST", "/api/login", apiLogin("brunocosta", "brunocosta-pw"), "application/json", map[string]any{"accept": "json"})
	if r.Forwarded || r.Status != 403 || str(jsonOf(t, r.Body), "error") != "link_pending" {
		t.Fatalf("outra conta: %d %s", r.Status, r.Body)
	}
	if w.eng.Metrics()["auth_point_crossed"] != 3 {
		t.Fatalf("%v", w.eng.Metrics())
	}
}

func TestUnknownLoginWithoutAccountIsRefusedUnlessBound(t *testing.T) {
	w := authWorld(t, nil)
	w.run(groupPolicy, paranoiaStep, onboardAlice, passkeyB1)
	change := []byte(`{"current_password":"alicemartins-pw","new_password":"x"}`)
	// sem a sessão da aplicação presa à passkey: recusa, sem ir à aplicação
	calls := w.app.calls
	r := w.do("b1", "POST", "/conta/senha", change, "application/json", map[string]any{"accept": "json"})
	if r.Forwarded || r.Status != 403 || str(jsonOf(t, r.Body), "error") != "login_unverifiable" || w.app.calls != calls {
		t.Fatalf("sem vínculo: %d %s", r.Status, r.Body)
	}
	nav := map[string]any{"headers": map[string]any{"Sec-Fetch-Mode": "navigate", "Accept-Language": "pt-BR"}}
	r = w.do("b1", "POST", "/conta/senha", form("senha_atual", "a", "senha_nova", "b"), ctForm, nav)
	if r.Status != 403 || !strings.Contains(string(r.Body), "Entrada não permitida aqui") || !strings.Contains(string(r.Body), "Example App") {
		t.Fatalf("página de recusa: %d %s", r.Status, r.Body)
	}
	// depois do login cruzado, a troca de senha da própria sessão passa
	w.run(st("op", "login", "browser", "b1", "login", "alicemartins", "expect", st("forwarded", true)))
	if r := w.do("b1", "POST", "/conta/senha", change, "application/json", map[string]any{"accept": "json"}); !r.Forwarded {
		t.Fatalf("sessão presa: %d %s", r.Status, r.Body)
	}
	if !strings.Contains(strings.Join(w.sink.audit, "\n"), "auth_point_refused") {
		t.Fatal("recusa sem auditoria")
	}
}

func TestDeclaredLoginPointCrossedLikeTheMainOne(t *testing.T) {
	w := authWorld(t, func(c *Config) {
		c.LoginPoints = []LoginPoint{{Path: "/m/entrar", Field: LoginField{Name: "usuario", Fold: true, Trim: true}}}
		c.UnknownLogin = UnknownMonitor
	})
	if !w.eng.Answers("POST", "/m/entrar") || w.eng.Answers("GET", "/m/entrar") {
		t.Fatal("ponto declarado sem o corpo inteiro")
	}
	w.run(groupPolicy, paranoiaStep, onboardAlice, passkeyB1)
	r := w.do("b1", "POST", "/m/entrar", form("usuario", " AliceMartins ", "senha", "alicemartins-pw"), ctForm, nil)
	if !r.Forwarded || r.Status != 302 {
		t.Fatalf("ponto declarado: %d %s", r.Status, r.Body)
	}
	r = w.do("b1", "POST", "/m/entrar", form("usuario", "brunocosta", "senha", "brunocosta-pw"), ctForm, map[string]any{"accept": "json"})
	if r.Forwarded || str(jsonOf(t, r.Body), "error") != "link_pending" {
		t.Fatalf("outra conta no ponto declarado: %d %s", r.Status, r.Body)
	}
	pts := w.eng.AuthPoints()
	if len(pts) != 1 || !pts[0].Declared || pts[0].Seen != 2 {
		t.Fatalf("%+v", pts)
	}
	// em monitor, mesmo em paranoia, o ponto achado só fica registrado (o resto da paranoia segue valendo)
	w.do("b1", "POST", "/api/login", apiLogin("brunocosta", "brunocosta-pw"), "application/json", map[string]any{"accept": "json"})
	if w.eng.Metrics()["auth_point_monitor"] != 1 {
		t.Fatalf("%v", w.eng.Metrics())
	}
}

func TestLinkPendingPageForNavigation(t *testing.T) {
	w := loadWorld(t)
	w.run(groupPolicy, onboardAlice, passkeyB1,
		st("op", "login", "browser", "b1", "login", "alicemartins", "expect", st("forwarded", true)))
	nav := map[string]any{"headers": map[string]any{"Sec-Fetch-Mode": "navigate", "Referer": "https://app.example.com/entrar?x=1", "Accept-Language": "en"}}
	r := w.do("b1", "POST", "/login", form("username", "brunocosta", "password", "brunocosta-pw"), ctForm, nav)
	body := string(r.Body)
	if r.Status != 403 || !strings.Contains(body, `data-flow="link"`) || !strings.Contains(body, "Confirm this account") ||
		!strings.Contains(body, `data-next="/entrar?x=1"`) {
		t.Fatalf("%d %s", r.Status, body)
	}
	nav["headers"].(map[string]any)["Referer"] = "https://evil.example/entrar"
	if body := string(w.do("b1", "POST", "/login", form("username", "brunocosta", "password", "brunocosta-pw"), ctForm, nav).Body); !strings.Contains(body, `data-next="/"`) {
		t.Fatalf("referer de fora virou endereço de volta: %s", body)
	}
}

func TestAuthPointsAreCapped(t *testing.T) {
	w := authWorld(t, nil)
	for i := 0; i < maxAuthPoints+10; i++ {
		w.do("b1", "POST", "/x/"+itoa(i+1), form("email", "a", "password", "b"), ctForm, map[string]any{"accept": "json"})
	}
	if len(w.eng.AuthPoints()) != maxAuthPoints || w.eng.Metrics()["auth_point_overflow"] != 10 {
		t.Fatalf("%d %v", len(w.eng.AuthPoints()), w.eng.Metrics()["auth_point_overflow"])
	}
}

// Nome de campo de login vindo do pedido só é guardado se for um nome válido (até 64 bytes, sem símbolos).
func TestDetectLoginIgnoresInvalidFieldName(t *testing.T) {
	long := strings.Repeat("x", 100) + "username"
	r := Request{Method: "POST", Path: "/x", Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		Body: []byte(url.Values{long: {"ana"}, "password": {"pw"}}.Encode())}
	c, ok := detectLogin(r)
	if !ok || c.login != "" {
		t.Fatalf("nome inválido aceito: %+v %v", c, ok)
	}
}
