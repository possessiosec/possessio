// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package challenge

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fake struct {
	srv   *httptest.Server
	calls atomic.Int32
	last  atomic.Value // url.Values
}

func newFake(t *testing.T, body string, delay time.Duration) *fake {
	f := &fake{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		v, _ := url.ParseQuery(string(b))
		f.last.Store(v)
		if delay > 0 {
			time.Sleep(delay)
		}
		w.Header().Set("content-type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func extEngine(t *testing.T, cfg map[string]any, endpoint string, attack bool) *Engine {
	t.Helper()
	c := mustCfg(t, cfg)
	e, err := New(c, Options{Key: testKey, Clock: func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) },
		Replay: &replay{}, Posture: StaticPosture(attack), Secret: "segredo", Endpoint: endpoint, HTTPTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var turnstileCfg = map[string]any{"provider": "turnstile", "turnstile": map[string]any{"siteKey": "site-1", "hostname": "app.example.com"}}

func TestTurnstileReplacesNative(t *testing.T) {
	f := newFake(t, `{"success":true,"hostname":"app.example.com","challenge_ts":"2026-11-29T11:59:30Z","error-codes":[]}`, 0)
	e := extEngine(t, turnstileCfg, f.srv.URL, true)
	o := e.Evaluate(req("jkt:a", nil))
	if o.Pass || o.ResponseHeaders[HeaderChallenge] != `turnstile sitekey="site-1"` {
		t.Fatalf("pede o Turnstile, não a prova de trabalho: %+v", o)
	}
	r := req("jkt:a", map[string]string{HeaderResponse: "tok-1"})
	r.RemoteIP = "203.0.113.9"
	o = e.Evaluate(r)
	if !o.Pass || o.ResponseHeaders[HeaderPass] == "" {
		t.Fatalf("token válido passa: %+v", o)
	}
	v := f.last.Load().(url.Values)
	if v.Get("secret") != "segredo" || v.Get("response") != "tok-1" {
		t.Fatalf("pedido ao provedor: %v", v)
	}
	if v.Has("remoteip") {
		t.Fatal("o IP do usuário não vai ao terceiro sem sendRemoteIp (minimização, LGPD)")
	}
	if o := e.Evaluate(r); o.Pass || o.Reason != "challenge.REPLAY" {
		t.Fatalf("o mesmo token não vale duas vezes: %+v", o)
	}
}

func TestTurnstileSendsIPOnlyWhenAsked(t *testing.T) {
	f := newFake(t, `{"success":true,"hostname":"app.example.com"}`, 0)
	cfg := map[string]any{"provider": "turnstile", "turnstile": map[string]any{"siteKey": "s", "sendRemoteIp": true}}
	e := extEngine(t, cfg, f.srv.URL, true)
	r := req("jkt:a", map[string]string{HeaderResponse: "t"})
	r.RemoteIP = "203.0.113.9"
	if o := e.Evaluate(r); !o.Pass {
		t.Fatalf("%+v", o)
	}
	if f.last.Load().(url.Values).Get("remoteip") != "203.0.113.9" {
		t.Fatal("remoteip pedido e não enviado")
	}
}

func TestTurnstileRefusals(t *testing.T) {
	for _, body := range []string{
		`{"success":false,"error-codes":["invalid-input-response"]}`,
		`{"success":true,"hostname":"evil.example.net"}`,
		`{"success":"true","hostname":"app.example.com"}`,
		`não é json`,
		`{"success":true,"hostname":"app.example.com","success":true}`,
	} {
		f := newFake(t, body, 0)
		e := extEngine(t, turnstileCfg, f.srv.URL, true)
		if o := e.Evaluate(req("jkt:a", map[string]string{HeaderResponse: "t"})); o.Pass || o.Reason != "challenge.INVALID" {
			t.Errorf("%s: %+v", body, o)
		}
	}
}

// Provedor fora do ar nunca abre: cai para a prova de trabalho nativa.
func TestProviderDownFallsBackToNative(t *testing.T) {
	f := newFake(t, `{"success":true}`, time.Second)
	e := extEngine(t, turnstileCfg, f.srv.URL, true)
	o := e.Evaluate(req("jkt:a", map[string]string{HeaderResponse: "t"}))
	if o.Pass || o.Reason != "challenge.PROVIDER_UNAVAILABLE" || !strings.HasPrefix(o.ResponseHeaders[HeaderChallenge], "pow v1.") {
		t.Fatalf("queda do provedor vira desafio nativo: %+v", o)
	}
	sol := solveFor(t, o)
	if o := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol})); !o.Pass {
		t.Fatalf("a solução nativa vale com provedor externo configurado: %+v", o)
	}
}

func TestNativeSolutionAlwaysAccepted(t *testing.T) {
	// A prova de trabalho nativa custa trabalho e é vinculada à chave: vale mesmo com provedor externo no ar.
	f := newFake(t, `{"success":true}`, 0)
	e := extEngine(t, turnstileCfg, f.srv.URL, true)
	sol := solveFor(t, e.issueNative("jkt:a", "challenge.REQUIRED"))
	if o := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol})); !o.Pass {
		t.Fatalf("%+v", o)
	}
}

var recaptchaCfg = map[string]any{"provider": "recaptcha-v3", "recaptchaV3": map[string]any{"siteKey": "rk", "action": "login",
	"minScore": 0.5, "underAttackMinScore": 0.7, "hostname": "app.example.com"}}

func TestRecaptchaScoreIsAdaptive(t *testing.T) {
	body := `{"success":true,"score":0.6,"action":"login","hostname":"app.example.com","challenge_ts":"2026-11-29T11:59:30Z"}`
	f := newFake(t, body, 0)
	if o := extEngine(t, map[string]any{"when": "always", "provider": "recaptcha-v3", "recaptchaV3": recaptchaCfg["recaptchaV3"]}, f.srv.URL, false).
		Evaluate(req("jkt:a", map[string]string{HeaderResponse: "t"})); !o.Pass {
		t.Fatalf("0.6 passa no modo normal (mínimo 0.5): %+v", o)
	}
	if o := extEngine(t, recaptchaCfg, f.srv.URL, true).Evaluate(req("jkt:a", map[string]string{HeaderResponse: "t2"})); o.Pass || o.Reason != "challenge.LOW_SCORE" {
		t.Fatalf("0.6 não passa sob ataque (mínimo 0.7): %+v", o)
	}
}

func TestRecaptchaActionAndHostname(t *testing.T) {
	for _, body := range []string{
		`{"success":true,"score":0.9,"action":"checkout","hostname":"app.example.com"}`,
		`{"success":true,"score":0.9,"action":"login","hostname":"evil.example.net"}`,
		`{"success":true,"action":"login","hostname":"app.example.com"}`,
	} {
		f := newFake(t, body, 0)
		if o := extEngine(t, recaptchaCfg, f.srv.URL, true).Evaluate(req("jkt:a", map[string]string{HeaderResponse: "t"})); o.Pass {
			t.Errorf("%s passou", body)
		}
	}
	e := extEngine(t, recaptchaCfg, "http://127.0.0.1:1", true)
	if o := e.Evaluate(req("jkt:a", nil)); o.ResponseHeaders[HeaderChallenge] != `recaptcha-v3 sitekey="rk", action="login"` {
		t.Fatalf("%+v", o)
	}
}

func TestExternalNeedsSecret(t *testing.T) {
	c := mustCfg(t, turnstileCfg)
	if _, err := New(c, Options{Key: testKey, Clock: time.Now, Replay: &replay{}, Posture: StaticPosture(true)}); err == nil {
		t.Fatal("provedor externo sem segredo aceito")
	}
}

func TestOversizedProviderResponse(t *testing.T) {
	f := newFake(t, `{"success":true,"hostname":"app.example.com","x":"`+strings.Repeat("a", 70_000)+`"}`, 0)
	e := extEngine(t, turnstileCfg, f.srv.URL, true)
	if o := e.Evaluate(req("jkt:a", map[string]string{HeaderResponse: "t"})); o.Pass {
		t.Fatal("resposta gigante aceita")
	}
}
