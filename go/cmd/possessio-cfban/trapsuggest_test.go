// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/ban"
)

// shop is a protected application in Portuguese: a few pages of a store.
func shop(t *testing.T, hosts *[]string) *httptest.Server {
	page := func(title, body string) string {
		return `<!doctype html><html lang="pt-BR"><head><title>` + title + `</title><script>var pedidoSecreto=1</script>
<meta name="description" content="Compre produtos com desconto e acompanhe o pedido"></head><body>
<nav><a href="/produtos">produtos</a> <a href="/carrinho">carrinho</a> <a href="/pedidos">meus pedidos</a>
<a href="https://outro.example/fora">fora</a> <a href="/categoria/roupas">categoria roupas</a></nav>
<h1>` + title + `</h1><ul><li>entrega do pedido</li><li>cupom de desconto no carrinho</li></ul>` + body + `</body></html>`
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hosts = append(*hosts, r.Host)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(page("loja de produtos", `<a href="/checkout">checkout</a>`)))
		case "/produtos", "/carrinho", "/pedidos":
			_, _ = w.Write([]byte(page("produtos do catálogo e estoque", "<h2>preço do produto e entrega</h2>")))
		case "/checkout":
			http.Redirect(w, r, "/login", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
}

// BK-TRAP21 (ST-974, ST-976): suggest reads the application from this server with the Host it expects, recognises a
// shop in Portuguese and offers names that fit, never an application host nor a name the zone already has.
func TestTrapSuggest(t *testing.T) {
	var hosts []string
	app := shop(t, &hosts)
	defer app.Close()
	api := &dnsAPI{}
	cf := httptest.NewServer(api)
	defer cf.Close()
	dir := t.TempDir()
	apps := filepath.Join(dir, "apps.env")
	env := filepath.Join(dir, "cloudflare-trap.env")
	tok := filepath.Join(dir, "cloudflare-trap.token")
	write := func(p, s string, mode os.FileMode) {
		if err := os.WriteFile(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(apps, "POSSESSIO_APPS=1\nPOSSESSIO_APP_1_NAME=loja\nPOSSESSIO_APP_1_HOST=loja.example.com\nPOSSESSIO_APP_1_UPSTREAM="+app.URL+"\nPOSSESSIO_APP_1_PREFIX=/\nPOSSESSIO_APP_1_MODE=monitor\n", 0o644)
	write(env, "POSSESSIO_TRAP_ZONE="+zone+"\nPOSSESSIO_TRAP_HOST=admin.example.com\nPOSSESSIO_TRAP_TARGET=203.0.113.10\n", 0o644)
	write(tok, "tok_SECRET_value_1234567890abcdef\n", 0o600)
	run1 := func(args ...string) (int, string, string) {
		var o, e bytes.Buffer
		code := run(append([]string{"trap", "suggest"}, args...), nil, &o, &e, time.Now)
		return code, o.String(), e.String()
	}
	// without the token: names come out, with a warning that the zone was not asked
	code, out, errOut := run1("-apps", apps, "-env", env, "-token", filepath.Join(dir, "none"), "-n", "8")
	if code != 0 || !strings.Contains(out, "niche retail, language pt (from the lang of the pages)") || !strings.Contains(errOut, "not checked") {
		t.Fatalf("suggest: %d %s %s", code, out, errOut)
	}
	t.Logf("%s", out)
	names := strings.Fields(strings.SplitN(out, "\n", 2)[1])
	if len(names) != 8 {
		t.Fatalf("names: %v", names)
	}
	for _, n := range names {
		if !strings.HasSuffix(n, ".example.com") || n == "loja.example.com" {
			t.Fatalf("bad name %q", n)
		}
	}
	for _, h := range hosts {
		if h != "loja.example.com" {
			t.Fatalf("application asked with Host %q", h)
		}
	}
	if len(hosts) < 3 || len(hosts) > suggestPages {
		t.Fatalf("pages read: %d", len(hosts))
	}
	// with the token: the zone name comes from Cloudflare and a name it already has is dropped
	api.recs = append(api.recs, map[string]any{"id": strings.Repeat("b", 32), "name": names[0], "type": "CNAME", "content": "x.example.net"})
	code, out, errOut = run1("-apps", apps, "-env", env, "-token", tok, "-api", cf.URL, "-n", "8")
	if code != 0 || strings.Contains(out, names[0]+"\n") || strings.Contains(errOut, "not checked") {
		t.Fatalf("suggest with the zone: %d %s %s", code, out, errOut)
	}
	if code, _, e := run1("-apps", apps, "-env", env, "-token", tok, "-api", cf.URL, "-domain", "other.com"); code != 2 || !strings.Contains(e, "not the zone") {
		t.Fatalf("foreign domain: %d %s", code, e)
	}
	// unreachable application: niche from the names only, still a suggestion
	write(apps, "POSSESSIO_APP_1_NAME=portal\nPOSSESSIO_APP_1_HOST=portal.example.com.br\nPOSSESSIO_APP_1_UPSTREAM=http://127.0.0.1:1\n", 0o644)
	if code, out, e := run1("-apps", apps, "-env", filepath.Join(dir, "none"), "-ban", filepath.Join(dir, "none"), "-token", filepath.Join(dir, "none")); code != 0 ||
		!strings.Contains(out, ".example.com.br") || !strings.Contains(e, "not reachable") {
		t.Fatalf("unreachable: %d %s %s", code, out, e)
	}
	if code, _, _ := run1("-apps", filepath.Join(dir, "none")); code != 2 {
		t.Fatal("missing apps.env accepted")
	}
}

// BK-TRAP21 (ST-977): only links that stay on the application are followed; scripts are not read.
func TestTrapParsePage(t *testing.T) {
	base, _ := url.Parse("http://10.0.0.5:8080")
	h := parsePage(strings.NewReader(`<html lang="es"><title>Mis pólizas</title><script>secreto()</script>
<a href="/polizas">pólizas</a><a href="//evil.example/x">x</a><a href="javascript:alert(1)">j</a>
<a href="http://loja.example.com/a">a</a><a href="../../etc">e</a><form action="/cotizar"></form>`), "loja.example.com", base)
	if h.lang != "es" || strings.Join(h.links, " ") != "/polizas /a /cotizar" {
		t.Fatalf("%+v", h)
	}
	for _, x := range h.texts {
		if strings.Contains(x, "secreto") {
			t.Fatalf("script read: %v", h.texts)
		}
	}
	if ban.GuessDomain([]string{"app.loja.com.br"}) != "loja.com.br" || ban.GuessDomain([]string{"api.example.com"}) != "example.com" {
		t.Fatal("guessDomain")
	}
}
