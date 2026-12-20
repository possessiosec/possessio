// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"bytes"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// withConfig remonta o motor do mundo do contrato com a configuração mudada (mesmos adaptadores).
func (w *world) withConfig(t *testing.T, change func(*Config)) {
	t.Helper()
	cfg := w.eng.cfg
	change(&cfg)
	eng, err := New(cfg, w.eng.d)
	if err != nil {
		t.Fatal(err)
	}
	w.eng = eng
}

var pngLogo = append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0}, 32)...)

func TestAssetsServedByTheGate(t *testing.T) {
	w := loadWorld(t)
	w.withConfig(t, func(c *Config) { c.Brand = Brand{Accent: "#0A7F5A", Logo: pngLogo} })
	cases := map[string]string{
		AssetPrefix + "ui.css":    "text/css",
		AssetPrefix + "theme.css": "text/css",
		AssetPrefix + "ui.js":     "text/javascript",
		LegacyScriptPath:          "text/javascript",
		AssetPrefix + "logo":      "image/png",
	}
	for path, ct := range cases {
		r := w.do("legacy", "GET", path, nil, "", nil)
		if r.Status != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), ct) || r.Header.Get("X-Content-Type-Options") != "nosniff" ||
			len(r.Body) == 0 || r.Forwarded {
			t.Errorf("%s: %d %q %d forwarded=%v", path, r.Status, r.Header.Get("Content-Type"), len(r.Body), r.Forwarded)
		}
	}
	if r := w.do("legacy", "GET", AssetPrefix+"theme.css", nil, "", nil); !strings.Contains(string(r.Body), "--pk-accent:#0a7f5a") {
		t.Errorf("tema sem a cor: %s", r.Body)
	}
	if r := w.do("legacy", "GET", AssetPrefix+"../login", nil, "", nil); r.Status != 404 || r.Forwarded {
		t.Errorf("caminho fora da lista: %d", r.Status)
	}
	if r := w.do("legacy", "POST", AssetPrefix+"ui.js", []byte("x=1"), ctForm, nil); r.Status != 405 {
		t.Errorf("POST no script: %d", r.Status)
	}
	if r := w.do("legacy", "HEAD", AssetPrefix+"ui.css", nil, "", nil); r.Status != 200 || len(r.Body) != 0 {
		t.Errorf("HEAD: %d %d", r.Status, len(r.Body))
	}
	if !w.eng.Answers("GET", AssetPrefix+"ui.css") || !w.eng.Answers("GET", LegacyScriptPath) {
		t.Error("o motor não responde pelos arquivos das páginas")
	}
	w2 := loadWorld(t)
	if r := w2.do("legacy", "GET", AssetPrefix+"logo", nil, "", nil); r.Status != 404 {
		t.Errorf("logo sem logo configurado: %d", r.Status)
	}
	if r := w2.do("legacy", "GET", AssetPrefix+"theme.css", nil, "", nil); !strings.Contains(string(r.Body), "#9d4b97") {
		t.Errorf("cor padrão: %s", r.Body)
	}
}

var inlineCode = regexp.MustCompile(`(?i)<script>|<script [^>]*>[^<]|\sstyle=|\son[a-z]+=|javascript:`)

func TestPagesCarryTheBrandInFourLanguages(t *testing.T) {
	want := map[string]string{"en": "Protected by Possessio", "pt-BR": "Protegido pelo Possessio", "es": "Protegido por Possessio", "zh-Hans": "由 Possessio 保护"}
	for lang, footer := range want {
		w := loadWorld(t)
		h := map[string]any{"headers": map[string]any{"Accept-Language": lang}}
		for _, path := range []string{PasskeyPrefix, OnboardPrefix, OnboardPrefix + "/start"} {
			r := w.do("b1", "GET", path, nil, "", h)
			body := string(r.Body)
			if r.Status != 200 || !strings.Contains(body, footer) || !strings.Contains(body, "Example App") ||
				!strings.Contains(body, `href="`+AssetPrefix+`ui.css"`) || !strings.Contains(body, `class="pk-b"`) ||
				!strings.Contains(body, `lang="`+lang+`"`) {
				t.Errorf("%s %s: %d sem marca: %s", lang, path, r.Status, body)
			}
			if inlineCode.MatchString(body) {
				t.Errorf("%s %s: código ou estilo inline: %s", lang, path, inlineCode.FindString(body))
			}
			if !strings.Contains(r.Header.Get("Content-Security-Policy"), "default-src 'self'") {
				t.Errorf("%s %s: sem CSP", lang, path)
			}
		}
	}
}

func TestSignInPageOffersCreation(t *testing.T) {
	w := loadWorld(t)
	w.do("b1", "GET", PasskeyPrefix, nil, "", nil)
	r := w.do("b1", "GET", PasskeyPrefix+"/start", nil, "", map[string]any{"headers": map[string]any{"Accept-Language": "pt-BR"}})
	body := string(r.Body)
	for _, s := range []string{`data-flow="signin"`, `id="pk-go"`, "Entrar com passkey", `href="` + OnboardPrefix + `"`, "Ainda não tenho passkey",
		`data-login-field="username"`, `data-login-format="form"`, `data-next="/"`, `src="` + AssetPrefix + `ui.js"`, "data-t-reverify="} {
		if !strings.Contains(body, s) {
			t.Errorf("página de entrada sem %q", s)
		}
	}
	if strings.Contains(body, "<form") || strings.Contains(strings.ToLower(body), "password") {
		t.Error("página de entrada com formulário ou senha")
	}
}

func TestCheckingPageContinuesWithoutForm(t *testing.T) {
	w := loadWorld(t)
	r := w.do("legacy", "GET", OnboardPrefix, nil, "", nil)
	body := string(r.Body)
	if !strings.Contains(body, `id="pk-continue" href="`+OnboardPrefix+`/start"`) || !strings.Contains(body, `data-flow="checking"`) ||
		strings.Contains(body, "<form") || strings.Contains(strings.ToLower(body), "password") || !r.RegisterDBSC {
		t.Fatalf("página inicial: %s", body)
	}
}

func TestOnboardPagesUseTheApplicationFieldNames(t *testing.T) {
	w := loadWorld(t)
	w.withConfig(t, func(c *Config) { c.PasswordField = "j_password"; c.LoginField.Name = "j_username" })
	w.do("b1", "GET", OnboardPrefix, nil, "", nil)
	body := string(w.do("b1", "GET", OnboardPrefix+"/start", nil, "", nil).Body)
	if !strings.Contains(body, `name="j_username"`) || !strings.Contains(body, `name="j_password" type="password"`) ||
		!strings.Contains(body, `action="`+OnboardPrefix+`/login"`) {
		t.Fatalf("formulário: %s", body)
	}
	// a resposta uniforme leva o formulário do código e o script de criação
	r := w.do("b1", "POST", OnboardPrefix+"/login", form("j_username", "x", "j_password", "y"), ctForm, nil)
	body = string(r.Body)
	if !strings.Contains(body, `id="pk-code-form"`) || !strings.Contains(body, `data-flow="onboard-code"`) || !strings.Contains(body, "data-t-created=") {
		t.Fatalf("página do código: %s", body)
	}
}

func TestJSONLoginGetsJSONBody(t *testing.T) {
	w := loadWorld(t)
	w.withConfig(t, func(c *Config) {
		c.LoginField = LoginField{Name: "email", Format: FormatJSON}
		c.PasswordField = "secret"
	})
	h := http.Header{}
	h.Set("Content-Type", ctForm)
	ct, body := w.eng.appLoginBody(Request{Header: h, Body: form("email", `a"b@x`, "secret", "p<w")})
	if ct != "application/json" || string(body) != `{"email":"a\"b@x","secret":"p\u003cw"}` {
		t.Fatalf("%s %s", ct, body)
	}
	if _, err := w.eng.cfg.LoginField.Extract(ct, body, ""); err != nil {
		t.Fatalf("o corpo convertido não é lido: %v", err)
	}
	// campo a mais, repetido ou faltando: segue como veio e a extração recusa
	for _, b := range [][]byte{form("email", "a", "secret", "b", "x", "1"), form("email", "a", "email", "b", "secret", "c"), form("email", "a")} {
		if ct, out := w.eng.appLoginBody(Request{Header: h, Body: b}); ct != ctForm || !bytes.Equal(out, b) {
			t.Errorf("%s mudou: %s", b, out)
		}
	}
}

func TestNextAddressSurvivesThePasskey(t *testing.T) {
	w := loadWorld(t)
	w.run(paranoiaStep)
	nav := map[string]any{"query": "tab=2", "headers": map[string]any{"Sec-Fetch-Mode": "navigate"}}
	r := w.do("b1", "GET", "/conta/extrato", nil, "", nav)
	if r.Status != 303 || r.Header.Get("Location") != PasskeyPrefix {
		t.Fatalf("%d %q", r.Status, r.Header.Get("Location"))
	}
	w.do("b1", "GET", PasskeyPrefix, nil, "", nil)
	body := string(w.do("b1", "GET", PasskeyPrefix+"/start", nil, "", nil).Body)
	if !strings.Contains(body, `data-next="/conta/extrato?tab=2"`) {
		t.Fatalf("sem o endereço de volta: %s", body)
	}
	// API e caminhos que não são da própria origem não gravam
	for _, opts := range []map[string]any{{"accept": "json", "headers": map[string]any{"Sec-Fetch-Mode": "navigate"}}, {}} {
		r := w.do("b2", "GET", "/conta", nil, "", opts)
		for _, c := range r.Header.Values("Set-Cookie") {
			if strings.HasPrefix(c, CookieNext+"=") {
				t.Errorf("gravou o endereço de volta em %v", opts)
			}
		}
	}
	for _, bad := range []string{"//evil.example/x", "/\\evil", "/.possessio/passkey", "/a b", "", "relative", "/" + strings.Repeat("a", maxNext)} {
		if safeNext(bad) {
			t.Errorf("safeNext(%q)", bad)
		}
	}
	// o cookie do endereço nunca chega à aplicação
	if v := StripOwnCookies(http.Header{"Cookie": {CookieNext + "=%2Fx; app_session=1"}}).Get("Cookie"); v != "app_session=1" {
		t.Errorf("cookie levado à aplicação: %q", v)
	}
}

func TestBrandAndFieldValidation(t *testing.T) {
	w := loadWorld(t)
	for name, change := range map[string]func(*Config){
		"cor":           func(c *Config) { c.Brand.Accent = "red;}body{display:none" },
		"logo svg":      func(c *Config) { c.Brand.Logo = []byte(`<svg onload="alert(1)"/>`) },
		"logo grande":   func(c *Config) { c.Brand.Logo = append(append([]byte{}, pngLogo...), make([]byte, maxLogo)...) },
		"campo senha":   func(c *Config) { c.PasswordField = `pw" autofocus x="` },
		"campo login":   func(c *Config) { c.LoginField.Name = "user name" },
		"formato":       func(c *Config) { c.LoginField.Format = "xml" },
		"modo":          func(c *Config) { c.UnknownLogin = "maybe" },
		"ponto repete":  func(c *Config) { c.LoginPoints = []LoginPoint{{Path: "/login", Field: LoginField{Name: "u"}}} },
		"ponto caminho": func(c *Config) { c.LoginPoints = []LoginPoint{{Path: "api/login", Field: LoginField{Name: "u"}}} },
		"ponto logout":  func(c *Config) { c.LoginPoints = []LoginPoint{{Path: "/logout", Field: LoginField{Name: "u"}}} },
	} {
		cfg := w.eng.cfg
		change(&cfg)
		if _, err := New(cfg, w.eng.d); !errors.Is(err, ErrConfig) {
			t.Errorf("%s aceito", name)
		}
	}
	w.withConfig(t, func(c *Config) { c.AppName = `<script>x</script>`; c.Brand.Logo = pngLogo })
	body := string(w.do("legacy", "GET", OnboardPrefix, nil, "", nil).Body)
	if strings.Contains(body, "<script>x") || !strings.Contains(body, "&lt;script&gt;x") || !strings.Contains(body, `<img src="`+AssetPrefix+`logo"`) {
		t.Fatalf("nome não escapado ou logo ausente: %s", body)
	}
}
