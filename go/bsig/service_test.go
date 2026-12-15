// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package bsig_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/bsig"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

const origin = "https://app.example.com"

type fx struct {
	t    *testing.T
	now  time.Time
	g    *gate.Gate
	svc  *bsig.Service
	seq  int
	mode string
}

func newFx(t *testing.T, mode string, routes ...map[string]any) *fx {
	return newFxWith(t, mode, origin, nil, routes...)
}

func newFxWith(t *testing.T, mode, org string, store bsig.Store, routes ...map[string]any) *fx {
	t.Helper()
	return newFxCfg(t, mode, org, store, nil, routes...)
}

// newFxCfg é o newFxWith com um ajuste opcional na configuração da assinatura (cabeçalhos de sessão etc.).
func newFxCfg(t *testing.T, mode, org string, store bsig.Store, tweak func(*bsig.Config), routes ...map[string]any) *fx {
	t.Helper()
	f := &fx{t: t, now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), mode: mode}
	idp, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x, y := ecXY(idp)
	jwk := map[string]any{"kty": "EC", "crv": "P-256", "kid": "idp-1", "use": "sig", "alg": "ES256",
		"x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y)}
	web := map[string]any{"id": "web", "match": "/**", "backend": "legacy", "require": "browser-sig"}
	if mode != "enforce" {
		web["mode"], web["owner"], web["setAt"], web["expiresAt"] = mode, "time-web", "2026-11-30T00:00:00Z", "2026-12-20T00:00:00Z"
	}
	all := append([]any{web, map[string]any{"id": "api", "match": "/v1/**", "backend": "api", "require": "dpop"}}, toAny(routes)...)
	raw, _ := json.Marshal(map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         map[string]any{"issuer": "https://idp.example.com", "audience": "api", "jwks": map[string]any{"keys": []any{jwk}}},
		"defaultOrigin": org,
		"routes":        all,
	})
	cfg, err := gate.ParseConfig(string(raw), f.now, map[string]bool{"browser-sig": true})
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return f.now }
	replay := server.NewMemoryReplayCache(clock)
	bc := bsig.Config{Clock: clock, Replay: replay, Store: store, SessionCookies: []string{"PHPSESSID"},
		TicketKey: []byte(strings.Repeat("t", 32)), AppWorkers: []string{"/app-sw.js"}}
	if tweak != nil {
		tweak(&bc)
	}
	f.svc, err = bsig.New(bc)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.g = gate.NewWith(cfg, clock, replay, &gate.MemoryRegistry{}, server.AssertionKey{Kid: "k", Priv: priv},
		gate.Options{BrowserSignature: f.svc})
	return f
}

func toAny(l []map[string]any) []any {
	out := make([]any, len(l))
	for i, m := range l {
		out[i] = m
	}
	return out
}

func (f *fx) check(method, path string, h map[string][]string, body []byte) gate.Decision {
	f.seq++
	if h == nil {
		h = map[string][]string{}
	}
	return f.g.Check(&gate.CheckRequest{RequestID: "r" + strconv.Itoa(f.seq), Method: method, RawPath: path,
		Authority: "app.example.com", Headers: h, Body: body, BodySeen: true, EdgeCaller: true})
}

// browser é um navegador de teste: chave P-256 registrada pelo mesmo caminho que o SW usa.
type browser struct {
	k     *ecdsa.PrivateKey
	keyid string
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func sign(k *ecdsa.PrivateKey, msg string) []byte {
	h := sha256.Sum256([]byte(msg))
	r, s, _ := ecdsa.Sign(rand.Reader, k, h[:])
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

func (f *fx) register(org string) *browser {
	f.t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d := f.check("GET", "/.possessio/bs/challenge", nil, nil)
	if d.Kind != "respond" || d.Status != 200 {
		f.t.Fatalf("challenge: %+v", d)
	}
	var ch struct{ Nonce string }
	_ = json.Unmarshal([]byte(d.Body), &ch)
	kx, ky := ecXY(k)
	jwk := map[string]any{"kty": "EC", "crv": "P-256", "x": b64u(kx), "y": b64u(ky)}
	body, _ := json.Marshal(map[string]any{"jwk": jwk, "nonce": ch.Nonce, "sig": b64u(sign(k, "possessio-bs-register\n"+ch.Nonce+"\n"+org))})
	d = f.check("POST", "/.possessio/bs/register", map[string][]string{"content-type": {"application/json"}}, body)
	if d.Status != 200 {
		f.t.Fatalf("register: %+v", d)
	}
	var out struct{ Keyid string }
	_ = json.Unmarshal([]byte(d.Body), &out)
	id, _ := server.Thumbprint(jwk)
	if out.Keyid != id {
		f.t.Fatalf("keyid %q, quero %q", out.Keyid, id)
	}
	return &browser{k: k, keyid: id}
}

var nonceSeq int

// signed monta os cabeçalhos como o sw.js monta.
func (b *browser) signed(method, target string, body []byte, created int64, h map[string][]string) map[string][]string {
	if h == nil {
		h = map[string][]string{}
	}
	nonceSeq++
	nonce := b64u([]byte("nonce-de-teste-" + strconv.Itoa(1000000+nonceSeq)))
	comps := `"@method" "@target-uri"`
	base := `"@method": ` + method + "\n" + `"@target-uri": ` + target + "\n"
	if body != nil {
		d := sha256.Sum256(body)
		cd := "sha-256=:" + base64.StdEncoding.EncodeToString(d[:]) + ":"
		h["content-digest"] = []string{cd}
		comps += ` "content-digest"`
		base += `"content-digest": ` + cd + "\n"
	}
	params := "(" + comps + ");created=" + strconv.FormatInt(created, 10) + `;nonce="` + nonce + `";keyid="` + b.keyid + `";alg="ecdsa-p256-sha256";tag="possessio-bs"`
	base += `"@signature-params": ` + params
	h["signature-input"] = []string{"bs=" + params}
	h["signature"] = []string{"bs=:" + base64.StdEncoding.EncodeToString(sign(b.k, base)) + ":"}
	return h
}

func cookie(v string) map[string][]string {
	return map[string][]string{"cookie": {"PHPSESSID=" + v + "; other=1"}}
}

func TestOwnPathsAndBootstrap(t *testing.T) {
	f := newFx(t, "enforce")
	d := f.check("GET", "/.possessio/bs/sw.js", nil, nil)
	if d.Kind != "respond" || d.ResponseHeaders["service-worker-allowed"] != "/" || !strings.Contains(d.Body, "__possessioBS") {
		t.Fatalf("sw.js: %+v", d.ResponseHeaders)
	}
	if d := f.check("GET", "/.possessio/bs/nada", nil, nil); d.Status != 404 || d.Forward {
		t.Fatalf("caminho próprio desconhecido: %+v", d)
	}
	// BK-BS03: navegação sem assinatura recebe a partida, nunca a aplicação, mesmo com cookie vinculado
	nav := map[string][]string{"sec-fetch-mode": {"navigate"}, "cookie": {"PHPSESSID=abc"}}
	d = f.check("GET", "/index.php", nav, nil)
	if d.Kind != "respond" || d.Status != 200 || !strings.Contains(d.Body, "/.possessio/bs/boot.js") || d.ResponseHeaders["content-security-policy"] == "" {
		t.Fatalf("partida: %+v", d)
	}
	// pedido sem assinatura que não é navegação: recusado em enforce
	d = f.check("GET", "/api.php", map[string][]string{"sec-fetch-mode": {"cors"}}, nil)
	if d.Forward || d.Reason != "bsig.MISSING" || d.ResponseHeaders["possessio-bs-error"] != "bsig.MISSING" {
		t.Fatalf("sem assinatura: %+v", d)
	}
}

func TestSignedRequestsAndBinding(t *testing.T) {
	f := newFx(t, "enforce")
	b := f.register(origin)
	now := f.now.Unix()

	h := b.signed("GET", origin+"/index.php?x=1", nil, now, cookie("s1"))
	d := f.check("GET", "/index.php?x=1", h, nil)
	if !d.Forward || d.Kind != "allow" || d.RateKey != "bsig:"+b.keyid {
		t.Fatalf("assinado: %+v", d)
	}
	if len(d.ResponseCookies) != 1 || !strings.HasPrefix(d.ResponseCookies[0], bsig.TicketCookie+"=") {
		t.Fatalf("bilhete do WebSocket: %v", d.ResponseCookies)
	}
	// BK-BS14: o mesmo nonce não vale duas vezes
	if d := f.check("GET", "/index.php?x=1", h, nil); d.Forward || d.Reason != "bsig.REPLAY" {
		t.Fatalf("replay: %+v", d)
	}
	// corpo: Content-Digest confere, troca recusa, corpo não visto recusa
	body := []byte("ip=127.0.0.1&Submit=Submit")
	if d := f.check("POST", "/exec/", b.signed("POST", origin+"/exec/", body, now, cookie("s1")), body); !d.Forward {
		t.Fatalf("POST assinado: %+v", d)
	}
	if d := f.check("POST", "/exec/", b.signed("POST", origin+"/exec/", body, now, cookie("s1")), []byte("ip=127.0.0.1;id&Submit=Submit")); d.Forward || d.Reason != "bsig.DIGEST" {
		t.Fatalf("corpo trocado: %+v", d)
	}
	f.seq++
	d = f.g.Check(&gate.CheckRequest{RequestID: "x", Method: "POST", RawPath: "/exec/", Headers: b.signed("POST", origin+"/exec/", body, now, cookie("s1")), Body: nil, BodySeen: false, EdgeCaller: true})
	if d.Forward || d.Reason != "bsig.BODY_UNSEEN" {
		t.Fatalf("corpo não visto: %+v", d)
	}
	// alvo trocado (caminho) não confere
	if d := f.check("GET", "/admin.php", b.signed("GET", origin+"/index.php", nil, now, cookie("s1")), nil); d.Forward || d.Reason != "bsig.SIGNATURE" {
		t.Fatalf("alvo trocado: %+v", d)
	}
	// relógio fora da janela
	if d := f.check("GET", "/", b.signed("GET", origin+"/", nil, now-600, cookie("s1")), nil); d.Forward || d.Reason != "bsig.STALE" {
		t.Fatalf("created velho: %+v", d)
	}

	// BK-BS31: cookie vinculado sem assinatura é recusado (anti-downgrade)
	if d := f.check("GET", "/api.php", map[string][]string{"cookie": {"PHPSESSID=s1"}, "sec-fetch-mode": {"cors"}}, nil); d.Forward || d.Reason != "bsig.UNSIGNED_BOUND" {
		t.Fatalf("cookie vinculado sem assinatura: %+v", d)
	}
	// BK-BS32: o mesmo cookie assinado por outro navegador é recusado e apagado nele
	thief := f.register(origin)
	d = f.check("GET", "/index.php", thief.signed("GET", origin+"/index.php", nil, now, cookie("s1")), nil)
	if d.Forward || d.Reason != "bsig.SESSION_KEY_MISMATCH" || len(d.ResponseCookies) != 1 || !strings.Contains(d.ResponseCookies[0], "PHPSESSID=; Path=/; Max-Age=0") {
		t.Fatalf("cookie de outro navegador: %+v", d)
	}
	// e o ladrão com cookie novo segue normalmente (a sessão dele é dele)
	if d := f.check("GET", "/index.php", thief.signed("GET", origin+"/index.php", nil, now, cookie("s2")), nil); !d.Forward {
		t.Fatalf("sessão própria do segundo navegador: %+v", d)
	}
}

func TestKeyAndOrigin(t *testing.T) {
	store := bsig.NewMemoryStore(func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) }, 0, 0)
	other := newFxWith(t, "enforce", "https://outra.example.com", store)
	b := other.register("https://outra.example.com")
	f := newFxWith(t, "enforce", origin, store)
	if d := f.check("GET", "/", b.signed("GET", origin+"/", nil, f.now.Unix(), nil), nil); d.Forward || d.Reason != "bsig.ORIGIN" {
		t.Fatalf("chave de outra origem: %+v", d)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	unknown := &browser{k: k, keyid: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"}
	if d := f.check("GET", "/", unknown.signed("GET", origin+"/", nil, f.now.Unix(), nil), nil); d.Forward || d.Reason != "bsig.UNKNOWN_KEY" {
		t.Fatalf("chave desconhecida: %+v", d)
	}
	// registro repetido com o mesmo desafio é recusado
	d := f.check("GET", "/.possessio/bs/challenge", nil, nil)
	var ch struct{ Nonce string }
	_ = json.Unmarshal([]byte(d.Body), &ch)
	kx, ky := ecXY(k)
	jwk := map[string]any{"kty": "EC", "crv": "P-256", "x": b64u(kx), "y": b64u(ky)}
	body, _ := json.Marshal(map[string]any{"jwk": jwk, "nonce": ch.Nonce, "sig": b64u(sign(k, "possessio-bs-register\n"+ch.Nonce+"\n"+origin))})
	if d := f.check("POST", "/.possessio/bs/register", nil, body); d.Status != 200 {
		t.Fatalf("registro: %+v", d)
	}
	if d := f.check("POST", "/.possessio/bs/register", nil, body); d.Status != 400 {
		t.Fatalf("desafio reaproveitado: %+v", d)
	}
	// prova de posse de outra chave
	d = f.check("GET", "/.possessio/bs/challenge", nil, nil)
	_ = json.Unmarshal([]byte(d.Body), &ch)
	stranger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	body, _ = json.Marshal(map[string]any{"jwk": jwk, "nonce": ch.Nonce, "sig": b64u(sign(stranger, "possessio-bs-register\n"+ch.Nonce+"\n"+origin))})
	if d := f.check("POST", "/.possessio/bs/register", nil, body); d.Status != 400 {
		t.Fatalf("registro sem posse: %+v", d)
	}
}

func TestMonitorMode(t *testing.T) {
	f := newFx(t, "monitor")
	// sem vínculo, monitor deixa passar marcado
	d := f.check("GET", "/api.php", map[string][]string{"cookie": {"PHPSESSID=m1"}, "sec-fetch-mode": {"cors"}}, nil)
	if !d.Forward || d.Kind != "monitor-allow" || d.Reason != "bsig.MISSING" {
		t.Fatalf("monitor sem assinatura: %+v", d)
	}
	// em monitor a assinatura não cria vínculo: o mesmo cookie de outro navegador ainda passa
	b := f.register(origin)
	if d := f.check("GET", "/", b.signed("GET", origin+"/", nil, f.now.Unix(), cookie("m1")), nil); !d.Forward || d.Kind != "allow" {
		t.Fatalf("monitor assinado: %+v", d)
	}
	if d := f.check("GET", "/api.php", map[string][]string{"cookie": {"PHPSESSID=m1"}}, nil); !d.Forward {
		t.Fatalf("monitor não vincula: %+v", d)
	}
}

func TestWebSocketTicket(t *testing.T) {
	f := newFx(t, "enforce")
	b := f.register(origin)
	d := f.check("GET", "/", b.signed("GET", origin+"/", nil, f.now.Unix(), cookie("w1")), nil)
	ticket := strings.SplitN(d.ResponseCookies[0], ";", 2)[0]
	ws := func(c string) gate.Decision {
		return f.check("GET", "/ws", map[string][]string{"upgrade": {"websocket"}, "connection": {"Upgrade"}, "cookie": {c}}, nil)
	}
	if d := ws("PHPSESSID=w1; " + ticket); !d.Forward {
		t.Fatalf("upgrade com bilhete: %+v", d)
	}
	if d := ws("PHPSESSID=w1"); d.Forward || d.Reason != "bsig.TICKET" {
		t.Fatalf("upgrade sem bilhete: %+v", d)
	}
	f.now = f.now.Add(3 * time.Minute)
	if d := ws("PHPSESSID=w1; " + ticket); d.Forward {
		t.Fatalf("bilhete vencido: %+v", d)
	}
	f.now = f.now.Add(-3 * time.Minute)
	other := f.register(origin)
	d = f.check("GET", "/", other.signed("GET", origin+"/", nil, f.now.Unix(), nil), nil)
	otherTicket := strings.SplitN(d.ResponseCookies[0], ";", 2)[0]
	if d := ws("PHPSESSID=w1; " + otherTicket); d.Forward || d.Reason != "bsig.SESSION_KEY_MISMATCH" {
		t.Fatalf("bilhete de outro navegador com o cookie vinculado: %+v", d)
	}
	forged := strings.Replace(ticket, ticket[len(ticket)-4:], "AAAA", 1)
	if d := ws("PHPSESSID=w1; " + forged); d.Forward {
		t.Fatalf("bilhete forjado: %+v", d)
	}
}

func TestAppServiceWorker(t *testing.T) {
	f := newFx(t, "enforce")
	d := f.check("GET", "/app-sw.js", map[string][]string{"service-worker": {"script"}}, nil)
	if d.Kind != "respond" || !strings.Contains(d.Body, `importScripts("/app-sw.js?possessio-bs=orig")`) {
		t.Fatalf("invólucro: %+v", d)
	}
	if d := f.check("GET", "/app-sw.js?possessio-bs=orig", nil, nil); !d.Forward {
		t.Fatalf("original pelo invólucro: %+v", d)
	}
	if d := f.check("GET", "/app-sw.js", nil, nil); d.Forward {
		t.Fatalf("original sem marcador e sem assinatura: %+v", d)
	}
	if d := f.check("GET", "/outro-sw.js?possessio-bs=orig", nil, nil); d.Forward {
		t.Fatalf("marcador fora da lista: %+v", d)
	}
	if d := f.check("POST", "/app-sw.js?possessio-bs=orig", nil, []byte("x")); d.Forward {
		t.Fatalf("POST no original: %+v", d)
	}
}

// Aparelho nativo com DPoP numa rota browser-sig prova tudo no núcleo; cabeçalho DPoP forjado não cai no navegador.
func TestNativeOnBrowserRoute(t *testing.T) {
	f := newFx(t, "enforce")
	d := f.check("GET", "/index.php", map[string][]string{"dpop": {"lixo"}, "sec-fetch-mode": {"navigate"}}, nil)
	if d.Forward || !strings.HasPrefix(d.Reason, "proof.") && !strings.HasPrefix(d.Reason, "token.") {
		t.Fatalf("DPoP forjado: %+v", d)
	}
}

func TestConfig(t *testing.T) {
	raw := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},` +
		`"defaultOrigin":"https://app.example.com","routes":[{"id":"x","match":"/**","require":"dpop","browserSig":true}]}`
	if _, err := gate.ParseConfig(raw, time.Now(), map[string]bool{"browser-sig": true}); err == nil {
		t.Fatal("browserSig em rota dpop foi aceito")
	}
	raw = strings.Replace(raw, `"require":"dpop","browserSig":true`, `"require":"browser-sig"`, 1)
	if _, err := gate.ParseConfig(raw, time.Now(), map[string]bool{}); err == nil {
		t.Fatal("rota browser-sig sem o módulo foi aceita")
	}
	if _, err := bsig.New(bsig.Config{Clock: time.Now, Replay: server.NewMemoryReplayCache(nil), TicketKey: []byte("curta")}); err == nil {
		t.Fatal("TicketKey curta aceita")
	}
	if _, err := bsig.New(bsig.Config{Clock: time.Now, Replay: server.NewMemoryReplayCache(nil), AppWorkers: []string{"/.possessio/bs/x.js"}}); err == nil {
		t.Fatal("SW da aplicação no prefixo próprio aceito")
	}
}

// ecXY devolve as coordenadas X e Y (32 bytes cada) da chave pública P-256, pela forma não comprimida 0x04||X||Y.
func ecXY(k *ecdsa.PrivateKey) (x, y []byte) {
	pt, err := k.PublicKey.Bytes()
	if err != nil || len(pt) != 65 {
		panic("chave P-256 inválida")
	}
	return pt[1:33], pt[33:]
}
