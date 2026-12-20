// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"errors"
	"strings"
	"testing"
)

func passwordWorld(t *testing.T, noDirectory bool) *world {
	w := loadWorld(t)
	w.withConfig(t, func(c *Config) { c.Enroll = EnrollPassword })
	if noDirectory {
		cfg := w.eng.cfg
		d := w.eng.d
		d.Directory, d.Relay = nil, nil
		eng, err := New(cfg, d)
		if err != nil {
			t.Fatal(err)
		}
		w.eng = eng
	}
	return w
}

// createWith faz a criação do cadastro por senha: opções e registro.
func (w *world) createWith(t *testing.T, bname, auth string) string {
	r := w.do(bname, "POST", OnboardPrefix+"/options", nil, "", map[string]any{"accept": "json"})
	if r.Status != 200 {
		t.Fatalf("opções: %d %s", r.Status, r.Body)
	}
	opts := jsonOf(t, r.Body)["publicKey"].(map[string]any)
	r = w.do(bname, "POST", OnboardPrefix+"/register", w.register(w.auths[auth], str(opts, "challenge")), "application/json", map[string]any{"accept": "json"})
	return str(jsonOf(t, r.Body), "status")
}

func TestPasswordEnrollWithoutEmailCode(t *testing.T) {
	for _, noDir := range []bool{false, true} {
		w := passwordWorld(t, noDir)
		r := w.onboardLogin("b1", "alicemartins", "alicemartins-pw", nil)
		body := string(r.Body)
		if r.Status != 200 || !strings.Contains(body, `data-flow="onboard-create"`) || !strings.Contains(body, `id="pk-create"`) {
			t.Fatalf("noDir=%v: página de criação: %d %s", noDir, r.Status, body)
		}
		for _, m := range w.relay.out {
			if m.Kind == "code" {
				t.Fatalf("noDir=%v: mandou código por e-mail no cadastro por senha", noDir)
			}
		}
		if got := w.createWith(t, "b1", "A"); got != CredActive {
			t.Fatalf("noDir=%v: registro %q", noDir, got)
		}
		w.run(passkeyB1, st("op", "login", "browser", "b1", "login", "alicemartins", "expect", st("forwarded", true)))
		// com diretório, o aviso de passkey nova segue indo ao e-mail cadastrado
		notices := 0
		for _, m := range w.relay.out {
			if m.Kind == "notice" {
				notices++
			}
		}
		if (notices == 1) != !noDir {
			t.Fatalf("noDir=%v: %d avisos", noDir, notices)
		}
	}
}

func TestPasswordEnrollRefusesWrongPassword(t *testing.T) {
	w := passwordWorld(t, false)
	r := w.onboardLogin("b1", "alicemartins", "errada", map[string]any{})
	if r.Status != 200 || !strings.Contains(string(r.Body), "not accepted") || !strings.Contains(string(r.Body), `action="`+OnboardPrefix+`/login"`) {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if r := w.do("b1", "POST", OnboardPrefix+"/options", nil, "", map[string]any{"accept": "json"}); r.Status != 400 {
		t.Fatalf("opções sem login provado: %d", r.Status)
	}
	// o atraso mínimo vale também na recusa
	start := w.clock.Now()
	w.onboardLogin("b1", "alicemartins", "errada", nil)
	if w.clock.Now().Sub(start) < w.eng.cfg.MinDelay {
		t.Fatal("recusa sem o atraso mínimo")
	}
}

func TestPasswordEnrollFallsBackToEmailInParanoia(t *testing.T) {
	w := passwordWorld(t, false)
	w.run(paranoiaStep)
	r := w.onboardLogin("b1", "alicemartins", "alicemartins-pw", nil)
	if !strings.Contains(string(r.Body), `data-flow="onboard-code"`) || w.browser("b1").lastCode == "" {
		t.Fatalf("paranoia sem código: %s", r.Body)
	}
	if r := w.do("b1", "POST", OnboardPrefix+"/options", nil, "", map[string]any{"accept": "json"}); r.Status != 400 {
		t.Fatalf("opções por senha em paranoia: %d", r.Status)
	}
}

func TestPasswordEnrollFromTheEarlyOffer(t *testing.T) {
	w := passwordWorld(t, false)
	r := w.do("b1", "POST", "/login", form("username", "alicemartins", "password", "alicemartins-pw"), ctForm, nil)
	if r.Status != 303 || r.Header.Get("Location") != OnboardPrefix+"/offer" {
		t.Fatalf("oferta: %d %q", r.Status, r.Header.Get("Location"))
	}
	before := len(w.relay.out)
	r = w.do("b1", "POST", OnboardPrefix+"/early", nil, "", nil)
	if !strings.Contains(string(r.Body), `data-flow="onboard-create"`) || !strings.Contains(string(r.Body), `data-next="/home"`) || len(w.relay.out) != before {
		t.Fatalf("oferta por senha: %s", r.Body)
	}
	if got := w.createWith(t, "b1", "A"); got != CredActive {
		t.Fatalf("registro %q", got)
	}
}

func TestEnrollConfigValidation(t *testing.T) {
	w := loadWorld(t)
	cfg, d := w.eng.cfg, w.eng.d
	d.Directory, d.Relay = nil, nil
	if _, err := New(cfg, d); !errors.Is(err, ErrConfig) {
		t.Fatal("cadastro por e-mail sem diretório nem relay")
	}
	cfg.Enroll = "sms"
	if _, err := New(cfg, w.eng.d); !errors.Is(err, ErrConfig) {
		t.Fatal("modo de cadastro desconhecido")
	}
}

// BK-O95 (ST-1110, ST-1111): a senha sozinha não acrescenta passkey a conta que já tem uma. Com diretório e relay volta ao
// código por e-mail (BK-O27); sem eles, recusa e manda entrar com a passkey que já existe.
func TestPasswordEnrollRefusesAccountWithPasskey(t *testing.T) {
	for _, noDir := range []bool{false, true} {
		w := passwordWorld(t, noDir)
		w.onboardLogin("b1", "alicemartins", "alicemartins-pw", nil)
		if got := w.createWith(t, "b1", "A"); got != CredActive {
			t.Fatalf("noDir=%v: primeira passkey %q", noDir, got)
		}
		r := w.onboardLogin("b2", "alicemartins", "alicemartins-pw", nil)
		body := string(r.Body)
		if strings.Contains(body, `data-flow="onboard-create"`) {
			t.Fatalf("noDir=%v: senha sozinha abriu a criação numa conta com passkey: %s", noDir, body)
		}
		if noDir {
			if !strings.Contains(body, "This account already has a passkey") || w.browser("b2").lastCode != "" {
				t.Fatalf("sem diretório: %s", body)
			}
		} else if !strings.Contains(body, `data-flow="onboard-code"`) || w.browser("b2").lastCode == "" {
			t.Fatalf("com diretório, sem volta ao código: %s", body)
		}
		if r := w.do("b2", "POST", OnboardPrefix+"/options", nil, "", map[string]any{"accept": "json"}); r.Status != 400 {
			t.Fatalf("noDir=%v: opções por senha numa conta com passkey: %d", noDir, r.Status)
		}
	}
}

// BK-O95: outra passkey nasce entre o login por senha e o registro; o registro fica retido para revisão.
func TestPasswordEnrollHeldWhenPasskeyAppearsMeanwhile(t *testing.T) {
	w := passwordWorld(t, true)
	w.onboardLogin("b1", "alicemartins", "alicemartins-pw", nil)
	w.onboardLogin("b2", "alicemartins", "alicemartins-pw", nil)
	if got := w.createWith(t, "b1", "A"); got != CredActive {
		t.Fatalf("primeira %q", got)
	}
	if got := w.createWith(t, "b2", "B"); got != "held" {
		t.Fatalf("segunda pela senha sozinha: %q", got)
	}
}

// Diretório configurado e fora do ar: o cadastro por senha recusa (não sabe se a conta está desativada).
func TestPasswordEnrollRefusesWhenDirectoryDown(t *testing.T) {
	w := passwordWorld(t, false)
	w.dir.down = true
	r := w.onboardLogin("b1", "alicemartins", "alicemartins-pw", nil)
	if strings.Contains(string(r.Body), `data-flow="onboard-create"`) || !strings.Contains(string(r.Body), "not accepted") {
		t.Fatalf("diretório fora: %s", r.Body)
	}
	if r := w.do("b1", "POST", OnboardPrefix+"/options", nil, "", map[string]any{"accept": "json"}); r.Status != 400 {
		t.Fatalf("opções com diretório fora: %d", r.Status)
	}
}

// Sem como mandar o código (diretório sem relay, ou conta sem e-mail no diretório), a conta com passkey recusa.
func TestPasswordEnrollRefusesAccountWithPasskeyWithoutCodePath(t *testing.T) {
	for _, c := range []struct {
		login   string
		noRelay bool
	}{{"alicemartins", true}, {"noaddress", false}} {
		w := passwordWorld(t, false)
		if c.noRelay {
			d := w.eng.d
			d.Relay = nil
			eng, err := New(w.eng.cfg, d)
			if err != nil {
				t.Fatal(err)
			}
			w.eng = eng
		}
		pw := w.account(c.login).password
		w.onboardLogin("b1", c.login, pw, nil)
		if got := w.createWith(t, "b1", "A"); got != CredActive {
			t.Fatalf("%s: primeira passkey %q", c.login, got)
		}
		r := w.onboardLogin("b2", c.login, pw, nil)
		if !strings.Contains(string(r.Body), "This account already has a passkey") || w.browser("b2").lastCode != "" {
			t.Fatalf("%s noRelay=%v: %s", c.login, c.noRelay, r.Body)
		}
	}
}

// downStore falha ao listar as passkeys da conta: o cadastro por senha não sabe se ela já tem uma e recusa.
type downStore struct{ *MemoryStore }

func (downStore) CredentialsOf(string) ([]CredentialRecord, error) { return nil, errors.New("down") }

func TestPasswordEnrollRefusesWhenRegistryDown(t *testing.T) {
	w := passwordWorld(t, true)
	d := w.eng.d
	d.Store = downStore{w.store}
	eng, err := New(w.eng.cfg, d)
	if err != nil {
		t.Fatal(err)
	}
	w.eng = eng
	r := w.onboardLogin("b1", "alicemartins", "alicemartins-pw", nil)
	if strings.Contains(string(r.Body), `data-flow="onboard-create"`) || !strings.Contains(string(r.Body), "This account already has a passkey") {
		t.Fatalf("registro fora: %s", r.Body)
	}
}
