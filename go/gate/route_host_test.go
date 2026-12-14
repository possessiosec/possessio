// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate_test

import (
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
)

// Duas aplicações em hosts diferentes, as duas na raiz (ensaio amd64: DVWA e Juice Shop atrás da mesma borda).
// O gate escolhia a rota só pelo caminho, recusava as duas em "/**" como ambíguas e, com prefixos diferentes,
// mandava todo o resto do segundo host para a rota padrão.
func hostConfig(t *testing.T, routes ...string) (*gate.Config, error) {
	t.Helper()
	text := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},` +
		`"defaultOrigin":"https://api.example.com","routes":[` + strings.Join(routes, ",") + `]}`
	return gate.ParseConfig(text, time.Unix(1_800_000_000, 0), nil)
}

const (
	routeVela = `{"id":"dvwa","match":"/**","origin":"https://vela.example.com"}`
	routeOrla = `{"id":"juice","match":"/**","origin":"https://orla.example.com"}`
	routeRest = `{"id":"juice-rest","match":"/rest/**","origin":"https://orla.example.com"}`
)

func TestRouteChoiceByHostAndPath(t *testing.T) {
	c, err := hostConfig(t, routeVela, routeOrla, routeRest)
	if err != nil {
		t.Fatalf("mesmo caminho em hosts diferentes recusado: %v", err)
	}
	cases := []struct{ host, path, want string }{
		{"vela.example.com", "/login.php", "dvwa"},
		{"orla.example.com", "/", "juice"},
		{"ORLA.example.com:443", "/main.js", "juice"},
		{"orla.example.com", "/rest/products", "juice-rest"},
		// a rota do próprio host vence a rota mais específica de outro host
		{"vela.example.com", "/rest/products", "dvwa"},
	}
	for _, tc := range cases {
		if got := c.RouteForHost(tc.host, tc.path, "GET").ID; got != tc.want {
			t.Errorf("%s %s -> %s, quero %s", tc.host, tc.path, got, tc.want)
		}
	}
}

func TestRouteSameHostSamePathStillAmbiguous(t *testing.T) {
	if _, err := hostConfig(t, routeVela, `{"id":"dvwa2","match":"/**","origin":"https://vela.example.com"}`); err == nil {
		t.Fatal("duas rotas do mesmo host no mesmo caminho foram aceitas")
	}
	// sem origem as duas caem na defaultOrigin: continua ambíguo
	if _, err := hostConfig(t, `{"id":"a","match":"/**"}`, `{"id":"b","match":"/**"}`); err == nil {
		t.Fatal("duas rotas da origem padrão no mesmo caminho foram aceitas")
	}
}

// Com hosts declarados, um host que nenhuma rota declara vai para a rota padrão (dpop, enforce), nunca para a rota
// de outro host; nome com ponto final, caixa e porta 443 são o mesmo host.
func TestRouteUndeclaredHostGetsDefault(t *testing.T) {
	c, err := hostConfig(t, routeVela, routeOrla, routeRest)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"outro.example.com", "vela.example.com.evil", "orla.example.com:8443"} {
		if got := c.RouteForHost(h, "/rest/x", "GET").ID; got != "default" {
			t.Errorf("host não declarado %q -> %s, quero default", h, got)
		}
	}
	for _, h := range []string{"vela.example.com.", "VELA.Example.COM.:443"} {
		if got := c.RouteForHost(h, "/login.php", "GET").ID; got != "dvwa" {
			t.Errorf("%q -> %s, quero dvwa", h, got)
		}
	}
	// Uma origem só: o host não decide, a rota segue pelo caminho (instalação de uma aplicação).
	one, err := hostConfig(t, routeVela)
	if err != nil {
		t.Fatal(err)
	}
	if got := one.RouteForHost("203.0.113.5", "/login.php", "GET").ID; got != "dvwa" {
		t.Errorf("uma origem, host qualquer -> %s, quero dvwa", got)
	}
}

// Host que nenhuma rota declara: a escolha não pode depender da ordem do arquivo.
func TestRouteUnknownHostIgnoresFileOrder(t *testing.T) {
	a, err := hostConfig(t, routeVela, routeOrla, routeRest)
	if err != nil {
		t.Fatal(err)
	}
	b, err := hostConfig(t, routeRest, routeOrla, routeVela)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/", "/rest/x", "/a"} {
		for _, h := range []string{"", "outro.example.com"} {
			if x, y := a.RouteForHost(h, p, "GET").ID, b.RouteForHost(h, p, "GET").ID; x != y {
				t.Errorf("host %q %s: %s numa ordem, %s na outra", h, p, x, y)
			}
		}
	}
}

// Host que alguma rota declara nunca herda a rota de outro host: sem rota dele que case, vale a rota padrão.
func TestRouteDeclaredHostNeverBorrowsAnotherHost(t *testing.T) {
	c, err := hostConfig(t, `{"id":"dvwa-app","match":"/app/**","origin":"https://vela.example.com"}`, routeOrla)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.RouteForHost("vela.example.com", "/other", "GET").ID; got != "default" {
		t.Fatalf("vela /other -> %s, quero default", got)
	}
	if got := c.RouteForHost("vela.example.com", "/app/x", "GET").ID; got != "dvwa-app" {
		t.Fatalf("vela /app/x -> %s", got)
	}
}
