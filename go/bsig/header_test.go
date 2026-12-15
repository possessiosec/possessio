// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package bsig_test

import (
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/bsig"
	"possessiosec.com/possessio/go/server"
)

// Aplicação de página única (o Juice Shop, por exemplo): o login é um token no Authorization e, em algumas rotas,
// o mesmo token num cookie. Os dois caminhos ficam vinculados à mesma chave (BK-BS34..BS37).
func spa(c *bsig.Config) {
	c.SessionCookies = []string{"token"}
	c.SessionHeaders = []string{"authorization"}
}

// token opaco da vítima (o vínculo não depende do formato do token)
const tokVitima = "token-opaco-da-vitima-0001"

func bearer(tok string, extra ...string) map[string][]string {
	h := map[string][]string{"authorization": {"Bearer " + tok}, "sec-fetch-mode": {"cors"}}
	for i := 0; i+1 < len(extra); i += 2 {
		h[extra[i]] = append(h[extra[i]], extra[i+1])
	}
	return h
}

// ST-950 (token roubado), ST-951 (grafia do esquema), ST-952 (token no cookie).
func TestHeaderTokenBinding(t *testing.T) {
	f := newFxCfg(t, "enforce", origin, nil, spa)
	vitima := f.register(origin)
	now := f.now.Unix()

	// BK-BS35: o primeiro pedido assinado com o token cria o vínculo
	if d := f.check("GET", "/rest/basket/1", vitima.signed("GET", origin+"/rest/basket/1", nil, now, bearer(tokVitima)), nil); !d.Forward {
		t.Fatalf("vítima assinada: %+v", d)
	}
	// o mesmo navegador continua passando
	if d := f.check("GET", "/rest/basket/1", vitima.signed("GET", origin+"/rest/basket/1", nil, now, bearer(tokVitima)), nil); !d.Forward {
		t.Fatalf("vítima de novo: %+v", d)
	}

	// token roubado, sem assinatura: recusado (anti-downgrade, BK-BS31 para o cabeçalho)
	if d := f.check("GET", "/rest/basket/1", bearer(tokVitima), nil); d.Forward || d.Reason != "bsig.UNSIGNED_BOUND" {
		t.Fatalf("token roubado sem assinatura: %+v", d)
	}
	// token roubado assinado pelo navegador do ladrão: recusado
	ladrao := f.register(origin)
	if d := f.check("GET", "/rest/basket/1", ladrao.signed("GET", origin+"/rest/basket/1", nil, now, bearer(tokVitima)), nil); d.Forward || d.Reason != "bsig.SESSION_KEY_MISMATCH" {
		t.Fatalf("token roubado em outro navegador: %+v", d)
	}
	// BK-BS36: grafia do esquema e espaços não mudam a credencial
	for _, v := range []string{"bearer " + tokVitima, "BEARER " + tokVitima, "Bearer   " + tokVitima, " Bearer " + tokVitima + " "} {
		h := map[string][]string{"authorization": {v}, "sec-fetch-mode": {"cors"}}
		if d := f.check("GET", "/rest/basket/1", h, nil); d.Forward || d.Reason != "bsig.UNSIGNED_BOUND" {
			t.Fatalf("variação %q passou: %+v", v, d)
		}
	}
	// sem esquema nenhum o núcleo do gate já recusa (token.SCHEME), antes da assinatura
	if d := f.check("GET", "/rest/basket/1", map[string][]string{"authorization": {tokVitima}, "sec-fetch-mode": {"cors"}}, nil); d.Forward {
		t.Fatalf("token sem esquema passou: %+v", d)
	}
	// BK-BS37: o mesmo token levado num cookie de sessão é a mesma credencial
	viaCookie := map[string][]string{"cookie": {"token=" + tokVitima}, "sec-fetch-mode": {"cors"}}
	if d := f.check("GET", "/rest/user/whoami", viaCookie, nil); d.Forward || d.Reason != "bsig.UNSIGNED_BOUND" {
		t.Fatalf("token no cookie sem assinatura: %+v", d)
	}
	if d := f.check("GET", "/rest/user/whoami", ladrao.signed("GET", origin+"/rest/user/whoami", nil, now, map[string][]string{"cookie": {"token=" + tokVitima}}), nil); d.Forward || d.Reason != "bsig.SESSION_KEY_MISMATCH" {
		t.Fatalf("token no cookie em outro navegador: %+v", d)
	}
	// a sessão própria do ladrão segue normal
	if d := f.check("GET", "/rest/basket/2", ladrao.signed("GET", origin+"/rest/basket/2", nil, now, bearer("token-do-ladrao")), nil); !d.Forward {
		t.Fatalf("sessão própria do ladrão: %+v", d)
	}
}

// Vínculo feito pelo cookie também prende o mesmo valor no cabeçalho (ST-952).
func TestHeaderTokenBoundFromCookie(t *testing.T) {
	f := newFxCfg(t, "enforce", origin, nil, spa)
	vitima := f.register(origin)
	if d := f.check("GET", "/", vitima.signed("GET", origin+"/", nil, f.now.Unix(), map[string][]string{"cookie": {"token=" + tokVitima}}), nil); !d.Forward {
		t.Fatalf("vítima pelo cookie: %+v", d)
	}
	if d := f.check("GET", "/rest/basket/1", bearer(tokVitima), nil); d.Forward || d.Reason != "bsig.UNSIGNED_BOUND" {
		t.Fatalf("cabeçalho com o valor vinculado pelo cookie: %+v", d)
	}
}

func TestHeaderTokenMonitor(t *testing.T) {
	f := newFxCfg(t, "monitor", origin, nil, spa)
	b := f.register(origin)
	if d := f.check("GET", "/", b.signed("GET", origin+"/", nil, f.now.Unix(), bearer("m1")), nil); !d.Forward {
		t.Fatalf("monitor assinado: %+v", d)
	}
	// em monitor nada é vinculado
	if d := f.check("GET", "/", bearer("m1"), nil); !d.Forward || d.Kind != "monitor-allow" {
		t.Fatalf("monitor não vincula: %+v", d)
	}
}

// ST-953, BK-BS38: credencial de sessão ambígua (cabeçalho de sessão repetido, ou mais de 8 credenciais) é recusada em
// qualquer modo: o gate não sabe qual delas a aplicação lê, e o ladrão esconderia a roubada entre outras.
// Dois Authorization o núcleo do gate já recusa (token.MULTIPLE); aqui vale para os outros cabeçalhos de sessão.
func TestSessionCredentialAmbiguous(t *testing.T) {
	for _, mode := range []string{"enforce", "monitor"} {
		f := newFxCfg(t, mode, origin, nil, func(c *bsig.Config) {
			spa(c)
			c.SessionHeaders = append(c.SessionHeaders, "x-auth-token")
		})
		b := f.register(origin)
		now := f.now.Unix()
		dois := map[string][]string{"x-auth-token": {"a", "b"}}
		if d := f.check("GET", "/", b.signed("GET", origin+"/", nil, now, dois), nil); d.Forward || d.Reason != "bsig.SESSION_AMBIGUOUS" {
			t.Fatalf("%s: dois x-auth-token: %+v", mode, d)
		}
		if d := f.check("GET", "/", map[string][]string{"x-auth-token": {"a", "b"}, "sec-fetch-mode": {"cors"}}, nil); d.Forward || d.Reason != "bsig.SESSION_AMBIGUOUS" {
			t.Fatalf("%s: dois x-auth-token sem assinatura: %+v", mode, d)
		}
		if d := f.check("GET", "/", b.signed("GET", origin+"/", nil, now, map[string][]string{"authorization": {"Bearer a", "Bearer b"}}), nil); d.Forward {
			t.Fatalf("%s: dois Authorization passaram: %+v", mode, d)
		}
		// oito credenciais distintas ainda passam (cada uma conta uma vez, no cookie e como credencial)
		var oito []string
		for i := 0; i < 8; i++ {
			oito = append(oito, "token=o"+strings.Repeat("x", i))
		}
		if d := f.check("GET", "/", b.signed("GET", origin+"/", nil, now, map[string][]string{"cookie": {strings.Join(oito, "; ")}}), nil); !d.Forward {
			t.Fatalf("%s: oito cookies de sessão: %+v", mode, d)
		}
		var partes []string
		for i := 0; i < 9; i++ {
			partes = append(partes, "token=v"+strings.Repeat("x", i))
		}
		muitos := map[string][]string{"cookie": {strings.Join(partes, "; ")}}
		if d := f.check("GET", "/", b.signed("GET", origin+"/", nil, now, muitos), nil); d.Forward || d.Reason != "bsig.SESSION_AMBIGUOUS" {
			t.Fatalf("%s: nove cookies de sessão: %+v", mode, d)
		}
	}
}

// Sem cabeçalhos de sessão configurados, o Authorization não é credencial (comportamento anterior).
func TestHeaderNotConfigured(t *testing.T) {
	f := newFx(t, "enforce")
	b := f.register(origin)
	if d := f.check("GET", "/", b.signed("GET", origin+"/", nil, f.now.Unix(), bearer("x1")), nil); !d.Forward {
		t.Fatalf("assinado: %+v", d)
	}
	ladrao := f.register(origin)
	if d := f.check("GET", "/", ladrao.signed("GET", origin+"/", nil, f.now.Unix(), bearer("x1")), nil); !d.Forward {
		t.Fatalf("sem SessionHeaders o cabeçalho não vincula: %+v", d)
	}
}

func TestHeaderConfig(t *testing.T) {
	base := func(h ...string) error {
		_, err := bsig.New(bsig.Config{Clock: time.Now, Replay: server.NewMemoryReplayCache(nil), SessionHeaders: h})
		return err
	}
	if err := base("authorization", "x-auth-token"); err != nil {
		t.Fatalf("válidos recusados: %v", err)
	}
	for _, n := range []string{"", "Authorization", "cookie", "signature", "signature-input", "content-digest", "dpop", "host", "x auth", "x:auth"} {
		if err := base(n); err == nil {
			t.Fatalf("cabeçalho %q aceito", n)
		}
	}
}

// ST-954, BK-BS38: o Envoy entrega ao gate cabeçalhos repetidos juntados por vírgula num valor só, e a aplicação pode ler
// só o primeiro. O ladrão que repete o cabeçalho com o token roubado, assinando com a própria chave, é recusado; sem essa recusa o
// valor juntado viraria uma credencial nova e passaria.
func TestSessionHeaderJoinedByEnvoy(t *testing.T) {
	for _, mode := range []string{"enforce", "monitor"} {
		f := newFxCfg(t, mode, origin, nil, func(c *bsig.Config) {
			spa(c)
			c.SessionHeaders = append(c.SessionHeaders, "x-auth-token")
		})
		vitima := f.register(origin)
		now := f.now.Unix()
		tok := "token-opaco-da-vitima-0002"
		if d := f.check("GET", "/", vitima.signed("GET", origin+"/", nil, now, map[string][]string{"x-auth-token": {tok}}), nil); !d.Forward {
			t.Fatalf("%s: vínculo: %+v", mode, d)
		}
		ladrao := f.register(origin)
		for _, v := range []string{tok + ",lixo", "lixo," + tok, tok + ", lixo", ","} {
			h := map[string][]string{"x-auth-token": {v}, "sec-fetch-mode": {"cors"}}
			if d := f.check("GET", "/", ladrao.signed("GET", origin+"/", nil, now, h), nil); d.Forward || d.Reason != "bsig.SESSION_AMBIGUOUS" {
				t.Fatalf("%s: x-auth-token %q passou: %+v", mode, v, d)
			}
		}
	}
}

// BK-BS36 vale só para o Authorization: nos outros cabeçalhos de sessão o valor é a credencial inteira. "tok lixo" não
// é "lixo": um token vinculado à vítima não fica preso a quem manda outro valor que termina nele, e vice-versa.
func TestSessionHeaderWholeValue(t *testing.T) {
	f := newFxCfg(t, "enforce", origin, nil, func(c *bsig.Config) { c.SessionHeaders = []string{"x-auth-token"} })
	vitima := f.register(origin)
	now := f.now.Unix()
	if d := f.check("GET", "/", vitima.signed("GET", origin+"/", nil, now, map[string][]string{"x-auth-token": {"lixo"}}), nil); !d.Forward {
		t.Fatalf("vínculo: %+v", d)
	}
	outro := f.register(origin)
	if d := f.check("GET", "/", outro.signed("GET", origin+"/", nil, now, map[string][]string{"x-auth-token": {"tok lixo"}}), nil); !d.Forward {
		t.Fatalf("\"tok lixo\" tratado como \"lixo\": %+v", d)
	}
	if d := f.check("GET", "/", outro.signed("GET", origin+"/", nil, now, map[string][]string{"x-auth-token": {"  lixo  "}}), nil); d.Forward || d.Reason != "bsig.SESSION_KEY_MISMATCH" {
		t.Fatalf("espaços em volta escaparam do vínculo: %+v", d)
	}
}
