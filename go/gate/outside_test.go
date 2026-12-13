// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"strings"
	"testing"
)

// boundTokenMode monta a rota dpop do caso htu-query-ignored no modo pedido e devolve o token vinculado do caso.
func boundTokenMode(t *testing.T, mode string) (*harness, map[string]any, string) {
	t.Helper()
	c, r := caseByID(t, "htu-query-ignored")
	mon, _ := caseByID(t, "monitor-device-unknown")
	route := c["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)
	for _, k := range []string{"mode", "owner", "setAt", "expiresAt", "changedBy"} {
		route[k] = mon["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)[k]
	}
	route["mode"] = mode
	h, err := newHarness(t, c)
	if err != nil {
		t.Fatal(err)
	}
	return h, r, strings.SplitN(header(r, "authorization"), " ", 2)[1]
}

// O gate decide sobre o que o backend pode ler: token vinculado na query ou num cookie é recusado em todo modo.
func TestBoundTokenOutsideAuthorizationIsRefused(t *testing.T) {
	for _, mode := range []string{"enforce", "monitor", "off"} {
		h, r, tok := boundTokenMode(t, mode)
		path := strings.SplitN(r["path"].(string), "?", 2)[0]
		cases := map[string]func(){
			"query access_token": func() { r["path"] = path + "?access_token=" + tok; r["headers"] = map[string]any{} },
			"query outro nome":   func() { r["path"] = path + "?t=" + tok; r["headers"] = map[string]any{} },
			"query codificada":   func() { r["path"] = path + "?%61ccess_token=x"; r["headers"] = map[string]any{} },
			"cookie":             func() { r["path"] = path; r["headers"] = map[string]any{"cookie": []any{"access_token=" + tok}} },
			"cookie juntado":     func() { r["path"] = path; r["headers"] = map[string]any{"cookie": []any{"a=1, at=" + tok}} },
		}
		for name, mut := range cases {
			mut()
			if d := h.gate.Check(request(h, r)); d.Forward {
				t.Errorf("%s/%s: passou %s %s", mode, name, d.Kind, d.Reason)
			}
		}
	}
}

// Rota com aparelho: o token do usuário com aparelho, mandado na query, ainda diz de quem é o pedido.
func TestRegisteredUserTokenInQueryIsBound(t *testing.T) {
	c, r := caseByID(t, "monitor-user-with-device-other-key")
	h, err := newHarness(t, c)
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.SplitN(header(r, "authorization"), " ", 2)[1]
	delete(r["headers"].(map[string]any), "authorization")
	r["path"] = strings.SplitN(r["path"].(string), "?", 2)[0] + "?x=" + tok
	if d := h.gate.Check(request(h, r)); d.Forward {
		t.Fatalf("usuário com aparelho passou com o token na query: %s %s", d.Kind, d.Reason)
	}
}

// Formas de Authorization no limite: nenhuma deixa o token vinculado passar sem prova.
func TestAuthorizationShapesNeverForwardBoundToken(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		h, r, tok := boundTokenMode(t, mode)
		for _, v := range []string{"DPoP " + tok + ",", "DPoP  " + tok, "DPoP\t" + tok, "DPoP " + tok + " ", " DPoP " + tok,
			"DPoP \"" + tok + "\"", "DPoP " + tok + ";", "dpop " + tok, "Bearer " + tok, "Basic " + tok, "DPoP " + tok + "==",
			`Digest username="a", response="` + tok + `"`, "DPoP " + strings.Repeat("a", maxTokenLength+1)} {
			r["headers"] = map[string]any{"authorization": []any{v}}
			if d := h.gate.Check(request(h, r)); d.Forward {
				t.Errorf("%s %.40q: passou %s %s", mode, v, d.Kind, d.Reason)
			}
		}
	}
}

// Outro esquema bem formado (Digest) é uma credencial só, da aplicação: não é ambíguo.
func TestWellFormedOtherSchemeIsNotAmbiguous(t *testing.T) {
	for _, v := range []string{
		`Digest username="a", realm="r", nonce="n", uri="/x?a=1,b", response="abc", qop=auth, nc=00000001`,
		`Basic YWxhZGRpbjpvcGVuc2VzYW1l`,
	} {
		if a := readAuthorization([]string{v}); a.state == credentialInvalid {
			t.Errorf("%q: recusado como ambíguo (%s)", v, a.reason)
		}
	}
	for _, v := range []string{`Digest username="a", username="b"`, `Digest username="a",`, `Digest username="a`, `Digest =x`} {
		if a := readAuthorization([]string{v}); a.state != credentialInvalid {
			t.Errorf("%q: aceito, devia ser ambíguo", v)
		}
	}
	h, r, _ := boundTokenMode(t, "monitor")
	r["headers"] = map[string]any{"authorization": []any{`Digest username="a", realm="r", response="abc"`}}
	if d := h.gate.Check(request(h, r)); d.Reason == "token.SCHEME" && !d.Forward && d.Status == 401 && d.Mode != "monitor" {
		t.Fatalf("Digest em monitor: %s %s", d.Kind, d.Reason)
	}
}
