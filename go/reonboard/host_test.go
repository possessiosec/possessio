// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"context"
	"net/http"
	"testing"
)

// Superfície do motor para o host (o gate no ext_authz, reonboard.md §12): o host encaminha as rotas protegidas e
// públicas; login, logout e as rotas próprias o motor atende e precisa da resposta da aplicação.

func TestAnswersOwnRoutesLoginAndLogout(t *testing.T) {
	w := loadWorld(t)
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"GET", OnboardPrefix, true}, {"POST", OnboardPrefix + "/login", true}, {"GET", PasskeyPrefix, true},
		{"POST", PasskeyPrefix + "/verify", true}, {"POST", "/login", true}, {"GET", "/login", false},
		{"GET", "/logout", true}, {"POST", "/logout", true}, {"GET", "/account", false}, {"GET", "/static/a.css", false},
		{"GET", "/.possessio/onboardx", false},
	} {
		if got := w.eng.Answers(c.method, c.path); got != c.want {
			t.Errorf("Answers(%s %s) = %v", c.method, c.path, got)
		}
	}
}

// Com HostForwards, a rota protegida e a pública não chamam a aplicação: o motor devolve a decisão de encaminhar.
// ST-856: sem DBSC, só com o DBSC desligado por duas assinaturas.
func TestHostForwardsDefersTheForward(t *testing.T) {
	w := loadWorld(t)
	dbscOff(t, w.eng) // navegador sem DBSC: só com o DBSC desligado por duas assinaturas (BK-O75)
	for _, path := range []string{"/account", "/static/a.css"} {
		h := http.Header{}
		h.Set("Cookie", "app_session=x; __Host-possessio-dbsc=y; other=1")
		r := w.eng.Handle(context.Background(), Request{Method: "GET", Path: path, Header: h, Source: "203.0.113.7", HostForwards: true})
		if !r.Forwarded || !r.Deferred || len(r.Body) != 0 {
			t.Fatalf("%s: %+v", path, r)
		}
	}
	// o login legado continua indo à aplicação, que cria a sessão (oferta antecipada da passkey, BK-O20)
	h := http.Header{}
	h.Set("Content-Type", ctForm)
	r := w.eng.Handle(context.Background(), Request{Method: "POST", Path: "/login", Header: h,
		Body: form("username", "alicemartins", "password", "alicemartins-pw"), Source: "203.0.113.7", HostForwards: true})
	if r.Deferred || r.Status != 303 || r.Header.Get("Location") != OnboardPrefix+"/offer" || len(r.Header.Values("Set-Cookie")) == 0 {
		t.Fatalf("login com HostForwards: %+v", r)
	}
}

func TestStripOwnCookiesExported(t *testing.T) {
	h := http.Header{}
	h.Set("Cookie", "a=1; __Host-pk=s; __Host-possessio-dbsc=x; __Host-possessio-dbsc-bound=y; b=2")
	if got := StripOwnCookies(h).Get("Cookie"); got != "a=1; b=2" {
		t.Fatalf("%q", got)
	}
}

// ReportSession leva o sinal à conta da sessão de passkey do pedido; cookie desconhecido não gera sinal.
func TestReportSessionSignalsTheSessionAccount(t *testing.T) {
	w := loadWorld(t)
	w.run(st("op", "onboard", "browser", "b1", "login", "alicemartins", "authenticator", "A", "expect", st("result", "active")),
		st("op", "passkey", "browser", "b1", "authenticator", "A", "expect", st("status", 200.0, "session", true)))
	pk := w.browser("b1").jar[CookiePK]
	if pk == "" {
		t.Fatal("sem sessão de passkey depois do onboarding")
	}
	bad := http.Header{}
	bad.Set("Cookie", CookiePK+"=desconhecido")
	w.eng.ReportSession(S5, bad, "203.0.113.7")
	if len(w.sink.events) != 0 {
		t.Fatalf("sinal sem sessão: %+v", w.sink.events)
	}
	h := http.Header{}
	h.Set("Cookie", CookiePK+"="+pk)
	w.eng.ReportSession(S5, h, "203.0.113.7")
	if len(w.sink.events) != 1 || w.sink.events[0].Signal != S5 || w.sink.events[0].Acct != Pseudonym(w.key, "alicemartins") ||
		w.sink.events[0].Source != "203.0.113.0/24" || w.eng.Metrics()["rechallenge"] != 1 {
		t.Fatalf("%+v %v", w.sink.events, w.eng.Metrics())
	}
	// a sessão foi encerrada pelo novo desafio (BK-O62): o mesmo cookie não gera outro sinal
	w.eng.ReportSession(S5, h, "203.0.113.7")
	if len(w.sink.events) != 1 {
		t.Fatalf("sessão encerrada ainda sinaliza: %+v", w.sink.events)
	}
}
