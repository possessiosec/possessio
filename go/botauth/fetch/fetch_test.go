// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fetch

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/botauth"
)

const jwks = `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`

// BK-WBA07; ST-804
func TestRefusesPrivateAndSpecialAddresses(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.0.1", "169.254.169.254", "::1", "fc00::1", "fe80::1", "0.0.0.0", "100.64.0.1", "224.0.0.1"} {
		if publicIP(net.ParseIP(ip)) {
			t.Fatalf("%s passou como público", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "2606:4700::1"} {
		if !publicIP(net.ParseIP(ip)) {
			t.Fatalf("%s recusado", ip)
		}
	}
}

// BK-WBA07
func TestBuildsAValidDirectory(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != WellKnown {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("content-type", MediaType)
		_, _ = w.Write([]byte(jwks))
	}))
	defer srv.Close()
	f := New()
	f.client = srv.Client() // laboratório: o teste fala com 127.0.0.1; a trava de endereço tem teste próprio
	f.client.CheckRedirect = noRedirect
	out, err := f.Directory([]string{srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	d, err := botauth.ParseDirectory(out)
	if err != nil || !d.Knows(strings.ToLower(srv.URL)) {
		t.Fatalf("%v %s", err, out)
	}
}

// BK-WBA07; ST-803, ST-804
func TestRefusesRedirectsBigBodiesAndPrivateKeys(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"redirecionamento": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://outro.example.com/", http.StatusFound)
		},
		"grande": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat(" ", MaxBody+1) + jwks))
		},
		"chave privada": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(strings.Replace(jwks, `"}]}`, `","d":"AA"}]}`, 1)))
		},
		"vazio": func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"keys":[]}`)) },
		"500":   func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) },
	} {
		srv := httptest.NewTLSServer(h)
		f := New()
		f.client = srv.Client()
		f.client.CheckRedirect = noRedirect
		if _, err := f.Directory([]string{srv.URL}); err == nil {
			t.Fatalf("%s: aceitou", name)
		}
		srv.Close()
	}
}

// BK-WBA07; ST-803
func TestRefusesNonHTTPSAgents(t *testing.T) {
	if _, err := New().Directory([]string{"http://signer.example.com"}); err == nil {
		t.Fatal("aceitou http")
	}
}

// BK-WBA07; ST-804
func TestDialerRefusesLoopback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(jwks)) }))
	defer srv.Close()
	if _, err := New().Directory([]string{srv.URL}); err == nil || !strings.Contains(err.Error(), "endereço") {
		t.Fatalf("o cliente padrão alcançou 127.0.0.1: %v", err)
	}
}
