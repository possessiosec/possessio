// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

// Revisão 4 (independente): "não sei" nunca vira "não". Cada teste compara o pedido plano (recusado) com uma
// variante que um backend real lê igual, ou mede uma regressão/DoS introduzida pela varredura nova.

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"possessiosec.com/possessio/go/server"
)

type countingRegistry struct {
	inner Registry
	bound atomic.Int64
	byJKT atomic.Int64
}

func (c *countingRegistry) FindByJKT(j string) (*server.DeviceRecord, error) {
	c.byJKT.Add(1)
	return c.inner.FindByJKT(j)
}
func (c *countingRegistry) HasBoundDevice(s string) (bool, error) {
	c.bound.Add(1)
	return c.inner.HasBoundDevice(s)
}
func (c *countingRegistry) Observe(o Observation) {}

type r4fix struct {
	g      *Gate
	idp    *ecdsa.PrivateKey
	dev    *ecdsa.PrivateKey // aparelho cadastrado da vítima (user-1)
	atk    *ecdsa.PrivateKey // chave do atacante, sem aparelho
	now    time.Time
	jti    atomic.Int64
	reg    *countingRegistry
	devs   *MemoryRegistry
	caches *CachingRegistry
}

// r4 monta duas rotas no modo pedido: /v1/accounts/** (dpop+device) e /v1/files/** (dpop).
func r4(t *testing.T, mode string, caching bool) *r4fix {
	t.Helper()
	return r4With(t, mode, caching, nil)
}

// r4With é o r4 com campos a mais por rota (id da rota -> campos) e rotas a mais ("dpop", backend com o mesmo id).
func r4With(t *testing.T, mode string, caching bool, extra map[string]map[string]any, more ...string) *r4fix {
	t.Helper()
	f := &r4fix{now: time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)}
	f.idp, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.dev, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.atk, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk := pubJWK(f.idp)
	jwk["kid"], jwk["use"], jwk["alg"] = "idp-1", "sig", "ES256"
	route := func(id, match, req string) map[string]any {
		r := map[string]any{"id": id, "match": match, "backend": id, "require": req}
		if mode != "enforce" {
			r["mode"], r["owner"], r["setAt"], r["expiresAt"], r["changedBy"] = mode, "team", "2027-01-14T08:00:00Z", "2027-01-28T08:00:00Z", "maintainer@example.com"
		}
		for k, v := range extra[id] {
			r[k] = v
		}
		return r
	}
	routes := []any{route("accounts", "/v1/accounts/**", "dpop+device"), route("files", "/v1/files/**", "dpop")}
	for _, id := range more {
		routes = append(routes, route(id, "/v1/"+id+"/**", "dpop"))
	}
	raw, _ := json.Marshal(map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         map[string]any{"issuer": "https://idp.example.com", "audience": "api", "jwks": map[string]any{"keys": []any{jwk}}},
		"defaultOrigin": chOrigin,
		"routes":        routes,
	})
	cfg, err := ParseConfig(string(raw), f.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return f.now }
	jkt, _ := server.Thumbprint(pubJWK(f.dev))
	f.devs = &MemoryRegistry{Devices: []*server.DeviceRecord{
		{DeviceID: "d1", Subject: "user-1", RegisteredJKTs: []string{jkt}, Active: true},
		{DeviceID: "d42", Subject: "42", RegisteredJKTs: []string{"other"}, Active: true},
	}}
	f.reg = &countingRegistry{inner: f.devs}
	var reg Registry = f.reg
	if caching {
		f.caches = NewCachingRegistry(f.reg, 30*time.Second, clock)
		reg = f.caches
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.g = NewWith(cfg, clock, server.NewMemoryReplayCache(clock), reg, server.AssertionKey{Kid: "k", Priv: priv},
		Options{Observer: NewObserver(reg, 16)})
	return f
}

// tok emite um token do IdP; key != nil põe cnf.jkt dessa chave.
func (f *r4fix) tok(sub any, key *ecdsa.PrivateKey) string {
	now := f.now.Unix()
	c := map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": sub, "iat": now, "exp": now + 600}
	if key != nil {
		jkt, _ := server.Thumbprint(pubJWK(key))
		c["cnf"] = map[string]any{"jkt": jkt}
	}
	return sign(f.idp, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"}, c)
}

// own: pedido do atacante com o próprio token vinculado e a própria prova, válido em enforce.
func (f *r4fix) own(method, path string) *CheckRequest {
	tok := f.tok("attacker", f.atk)
	htu := chOrigin + strings.SplitN(path, "?", 2)[0]
	proof := sign(f.atk, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": pubJWK(f.atk)},
		map[string]any{"jti": fmt.Sprintf("jti-%08d", f.jti.Add(1)), "htm": method, "htu": htu, "iat": f.now.Unix(), "ath": server.Ath(tok)})
	return &CheckRequest{RequestID: "r", Method: method, RawPath: path, Authority: "api.example.com",
		Headers: map[string][]string{"authorization": {"DPoP " + tok}, "dpop": {proof}}, SourceAddress: "203.0.113.7"}
}

// bare: pedido sem credencial nenhuma (monitor/off).
func bare(method, path string) *CheckRequest {
	return &CheckRequest{RequestID: "r", Method: method, RawPath: path, Authority: "api.example.com",
		Headers: map[string][]string{}, SourceAddress: "203.0.113.7"}
}

// base decide o pedido "do modo": em enforce traz a credencial do atacante, nos outros nada.
func (f *r4fix) base(mode, method, path string) *CheckRequest {
	if mode == "enforce" {
		return f.own(method, path)
	}
	return bare(method, path)
}

func withBody(r *CheckRequest, ct string, body []byte, extra ...string) *CheckRequest {
	r.Headers["content-type"] = []string{ct}
	r.Headers["content-length"] = []string{strconv.Itoa(len(body))}
	for i := 0; i+1 < len(extra); i += 2 {
		r.Headers[extra[i]] = []string{extra[i+1]}
	}
	r.Body, r.BodySeen = body, true
	return r
}

var allModes = []string{"enforce", "monitor", "off"}

// R4-1. Um trecho com "." e caracteres da classe do JWT logo antes do token (/v1.0/, 2.1/, a.b/) desloca os três
// segmentos do regex: o "payload" lido passa a ser o cabeçalho do token, o cnf some e o resto (".sig") não casa.
// Caminhos com versão (/api/v1.0/download/<token>) são comuns; o backend lê o segmento como o token.
func TestHiddenMoreDotBeforeTokenHidesCnf(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		plain := "/v1/files/download/" + victim
		if d := f.g.Check(f.base(mode, "GET", plain)); d.Forward {
			t.Fatalf("%s controle %s passou", mode, plain)
		}
		for _, p := range []string{
			"/v1/files/v1.0/download/" + victim,
			"/v1/files/report.pdf/" + victim,
			"/v1/files/download?next=v2.1/" + victim,
		} {
			if d := f.g.Check(f.base(mode, "GET", p)); d.Forward {
				t.Errorf("%s GET %s: passou (%s %q); sem o \"x.y/\" antes é recusado", mode, strings.Replace(p, victim, "<token cnf da vítima>", 1), d.Kind, d.Reason)
			}
		}
	}
}

// R4-2. Corpo com Content-Encoding: gzip. Express (body-parser, inflate: true por padrão) descomprime e
// passport-http-bearer lê req.body.access_token; o gate varre os bytes comprimidos.
func TestHiddenMoreGzipBodyHidesBoundToken(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		js := []byte(`{"access_token":"` + victim + `"}`)
		if d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/upload"), "application/json", js)); d.Forward {
			t.Fatalf("%s controle JSON cru passou", mode)
		}
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		_, _ = w.Write(js)
		_ = w.Close()
		d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/upload"), "application/json", z.Bytes(), "content-encoding", "gzip"))
		if d.Forward {
			t.Errorf("%s POST json gzip {access_token:<cnf vítima>}: passou (%s %q); cru é recusado", mode, d.Kind, d.Reason)
		}
	}
}

// R4-3. JSON em UTF-16. body-parser json aceita qualquer charset utf-* (iconv), Jackson detecta UTF-16 sozinho,
// System.Text.Json transcodifica pelo charset. Entre cada caractere vai um NUL e o regex não casa.
func TestHiddenMoreUTF16BodyHidesBoundToken(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		js := `{"access_token":"` + victim + `"}`
		var b bytes.Buffer
		for _, u := range utf16.Encode([]rune(js)) {
			_ = binary.Write(&b, binary.LittleEndian, u)
		}
		d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/upload"), "application/json; charset=utf-16le", b.Bytes()))
		if d.Forward {
			t.Errorf("%s POST json utf-16le {access_token:<cnf vítima>}: passou (%s %q)", mode, d.Kind, d.Reason)
		}
	}
}

// R4-4a. Corpo parcial (acima de 64 KiB o Envoy manda só o começo, allow_partial_message: true) em enforce: o gate
// nem olha a parte que recebeu. O token da vítima nos primeiros bytes passa com a credencial do atacante.
func TestHiddenMorePartialBodyIgnoredInEnforce(t *testing.T) {
	f := r4(t, "enforce", false)
	victim := f.tok("user-1", f.dev)
	form := []byte("access_token=" + victim + "&pad=" + strings.Repeat("a", 70_000))
	if d := f.g.Check(withBody(f.own("POST", "/v1/files/upload"), "application/x-www-form-urlencoded", form)); d.Forward {
		t.Fatalf("controle corpo inteiro passou")
	}
	r := withBody(f.own("POST", "/v1/files/upload"), "application/x-www-form-urlencoded", form)
	r.Body, r.BodySeen = form[:65536], false // o que o Envoy manda com x-envoy-auth-partial-body: true
	if d := f.g.Check(r); d.Forward {
		t.Errorf("enforce: corpo parcial com access_token=<cnf vítima> nos primeiros bytes passou (%s %q)", d.Kind, d.Reason)
	}
}

// R4-4b. HTTP/2 não exige content-length nem transfer-encoding: o corpo vem em quadros DATA. Em monitor/off,
// "corpo que não chegou inteiro" só é recusado se o pedido declara corpo por esses dois cabeçalhos.
func TestHiddenMorePartialBodyWithoutLengthHeaderPassesMonitorOff(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		form := []byte("access_token=" + victim + "&pad=" + strings.Repeat("a", 70_000))
		r := withBody(bare("POST", "/v1/files/upload"), "application/x-www-form-urlencoded", form)
		r.Body, r.BodySeen = form[:65536], false
		if d := f.g.Check(r); d.Forward {
			t.Fatalf("%s controle (com content-length) passou", mode)
		}
		delete(r.Headers, "content-length") // h2: só :method, :path, content-type
		if d := f.g.Check(r); d.Forward {
			t.Errorf("%s h2 POST form parcial sem content-length, access_token=<cnf vítima>: passou (%s %q)", mode, d.Kind, d.Reason)
		}
	}
}

// R4-5. Cookie de sessão do @supabase/ssr: "base64-" + base64url(JSON da sessão com access_token). O prefixo está
// na classe do b64Run, a decodificação começa desalinhada (7 caracteres) e sai lixo; o token nunca é lido.
// O mesmo vale para qualquer prefixo com [A-Za-z0-9+/_-] colado ao base64 ("v2_", "enc-").
func TestHiddenMoreBase64PrefixedCookieHidesBoundToken(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		sess := base64.RawURLEncoding.EncodeToString([]byte(`{"access_token":"` + victim + `","token_type":"bearer","expires_in":3600,"refresh_token":"r"}`))
		r := f.base(mode, "GET", "/v1/files/x")
		r.Headers["cookie"] = []string{"sb-abc-auth-token=" + sess}
		if d := f.g.Check(r); d.Forward {
			t.Fatalf("%s controle sem prefixo passou", mode)
		}
		r = f.base(mode, "GET", "/v1/files/x")
		r.Headers["cookie"] = []string{"sb-abc-auth-token=base64-" + sess}
		if d := f.g.Check(r); d.Forward {
			t.Errorf("%s cookie sb-abc-auth-token=base64-<sessão com token cnf>: passou (%s %q)", mode, d.Kind, d.Reason)
		}
		// cookie dividido em pedaços (supabase combineChunks, ASP.NET ChunkingCookieManager): o token cru cortado ao meio
		cut := len(victim) / 2
		r = f.base(mode, "GET", "/v1/files/x")
		r.Headers["cookie"] = []string{"at.0=" + victim[:cut] + "; at.1=" + victim[cut:]}
		if d := f.g.Check(r); d.Forward {
			t.Errorf("%s cookie em pedaços at.0/at.1 com o token cnf: passou (%s %q)", mode, d.Kind, d.Reason)
		}
	}
}

// R4-6. sub numérico (tymon/jwt-auth e outros usam o id inteiro): o gate não sabe de quem é o token, não pergunta
// ao cadastro, e trata como "sem aparelho". Com sub "42" em texto, o mesmo usuário é recusado.
func TestHiddenMoreNumericSubSkipsRegistry(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := r4(t, mode, false)
		r := bare("GET", "/v1/accounts/me")
		r.Headers["authorization"] = []string{"Bearer " + f.tok("42", nil)}
		if d := f.g.Check(r); d.Forward {
			t.Fatalf("%s controle sub \"42\" passou", mode)
		}
		r = bare("GET", "/v1/accounts/me")
		r.Headers["authorization"] = []string{"Bearer " + f.tok(42, nil)}
		if d := f.g.Check(r); d.Forward {
			t.Errorf("%s Bearer com sub 42 (número) de usuário com aparelho: passou (%s %q)", mode, d.Kind, d.Reason)
		}
	}
}

// R4-7. Opaco em JSON/multipart: access_token na query é recusado por nome em rota de token, mas o mesmo nome no
// corpo JSON (passport-http-bearer lê req.body.access_token) ou em multipart com o nome que o PHP converte
// ("access.token" vira access_token em $_POST) passa.
func TestHiddenMoreAccessTokenNameInBodyVariants(t *testing.T) {
	for _, mode := range []string{"monitor", "off", "enforce"} {
		f := r4(t, mode, false)
		if d := f.g.Check(f.base(mode, "POST", "/v1/files/up?access_token=opaque")); d.Forward {
			t.Fatalf("%s controle query passou", mode)
		}
		if d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/up"), "application/x-www-form-urlencoded", []byte("access.token=opaque"))); d.Forward {
			t.Fatalf("%s controle form access.token passou", mode)
		}
		d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/up"), "application/json", []byte(`{"access_token":"opaque"}`)))
		if d.Forward {
			t.Errorf("%s JSON {\"access_token\":\"opaque\"}: passou (%s %q); na query/form é recusado", mode, d.Kind, d.Reason)
		}
		mp := "--b\r\nContent-Disposition: form-data; name=\"access.token\"\r\n\r\nopaque\r\n--b--\r\n"
		d = f.g.Check(withBody(f.base(mode, "POST", "/v1/files/up"), "multipart/form-data; boundary=b", []byte(mp)))
		if d.Forward {
			t.Errorf("%s multipart name=\"access.token\" (PHP: access_token): passou (%s %q)", mode, d.Kind, d.Reason)
		}
	}
}

// R4-8 (regressão). Pedido legítimo em enforce com prova completa recusado por causa do conteúdo do arquivo enviado:
// multipart com o texto "access_token" em qualquer lugar (um .env, um log, código), ou um JWS > 16 KiB no corpo.
func TestHiddenMoreRegressionLegitUploadsRefused(t *testing.T) {
	f := r4(t, "enforce", false)
	mp := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"config.yaml\"\r\nContent-Type: text/plain\r\n\r\n" +
		"oauth:\n  access_token_ttl: 3600\n\r\n--b--\r\n"
	if d := f.g.Check(withBody(f.own("POST", "/v1/files/up"), "multipart/form-data; boundary=b", []byte(mp))); !d.Forward {
		t.Errorf("enforce, prova válida, upload de arquivo que contém \"access_token\": recusado (%d %q)", d.Status, d.Reason)
	}
	big := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(`{"line":"signed contract text"},`, 600)))
	jws := "eyJhbGciOiJFUzI1NiJ9." + big + ".c2ln"
	if d := f.g.Check(withBody(f.own("POST", "/v1/files/up"), "application/json", []byte(`{"signedDocument":"`+jws+`"}`))); !d.Forward {
		t.Errorf("enforce, prova válida, JSON com um JWS de %d bytes (documento assinado, VC): recusado (%d %q)", len(jws), d.Status, d.Reason)
	}
	// texto livre com algo que parece "x.y.<16K>" (uma URL com host e um blob)
	blob := "see cdn.example.com/" + strings.Repeat("A", 17_000)
	if d := f.g.Check(withBody(f.own("POST", "/v1/files/up"), "application/json", []byte(`{"note":"`+blob+`"}`))); !d.Forward {
		t.Errorf("enforce, prova válida, JSON com host.dominio/<blob 17K>: recusado (%d %q)", d.Status, d.Reason)
	}
}

// R4-9 (DoS). Numa rota com aparelho, cada JWT achado em qualquer lugar vira uma consulta ao cadastro
// (Postgres), sem deduplicar nem limitar; com o CachingRegistry do cmd, cada sub inventado fica no mapa para sempre
// (não há expulsão). Um pedido sem credencial nenhuma, dentro dos 32 KiB de cabeçalho do Envoy.
func TestHiddenMoreStraySubjectsAmplifyRegistry(t *testing.T) {
	f := r4(t, "enforce", true)
	var cookies []string
	for i := 0; len(strings.Join(cookies, "; ")) < 30_000; i++ {
		p := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u` + strconv.Itoa(i) + `"}`))
		cookies = append(cookies, "c"+strconv.Itoa(i)+"=aa."+p+".")
	}
	r := bare("GET", "/v1/accounts/me")
	r.Headers["cookie"] = []string{strings.Join(cookies, "; ")}
	start := time.Now()
	d := f.g.Check(r)
	el := time.Since(start)
	n := f.reg.bound.Load()
	t.Logf("um pedido de %d bytes de cookie: %d consultas HasBoundDevice, %d entradas no cache, %v, decisão %s %q",
		len(r.Headers["cookie"][0]), n, len(f.caches.bound), el, d.Kind, d.Reason)
	if n > 16 {
		t.Errorf("um pedido sem credencial fez %d consultas ao cadastro (sem limite nem deduplicação)", n)
	}
	for k := 0; k < 20; k++ { // sub diferente a cada pedido: o mapa só cresce
		var cs []string
		for i := 0; i < 50; i++ {
			p := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"r` + strconv.Itoa(k) + "-" + strconv.Itoa(i) + `-` + strings.Repeat("x", 400) + `"}`))
			cs = append(cs, "c"+strconv.Itoa(i)+"=aa."+p+".")
		}
		r := bare("GET", "/v1/accounts/me")
		r.Headers["cookie"] = []string{strings.Join(cs, "; ")}
		f.g.Check(r)
		f.now = f.now.Add(time.Minute) // TTL vencido não sai do mapa
	}
	if l := len(f.caches.bound); l > 100 {
		t.Errorf("o cache do cadastro guardou %d sujeitos inventados pelo cliente e não expulsa nenhum", l)
	}
}

// Sonda (não é achado): corpos legítimos perto de 64 KiB e o pior caso de CPU.
func TestHiddenMoreProbeBudget(t *testing.T) {
	f := r4(t, "enforce", false)
	img := make([]byte, 46_000)
	_, _ = rand.Read(img)
	txt := []byte(strings.Repeat("name,email,notes\nana,ana@example.com,hello world 1.2.3\n", 900))
	cases := map[string]struct{ ct, body string }{
		"json php \\/ base64 binário": {"application/json", `{"f":"` + strings.ReplaceAll(base64.StdEncoding.EncodeToString(img), "/", `\/`) + `"}`},
		"json php \\/ base64 texto":   {"application/json", `{"f":"` + strings.ReplaceAll(base64.StdEncoding.EncodeToString(txt[:46_000]), "/", `\/`) + `"}`},
		"form %-base64 texto":         {"application/x-www-form-urlencoded", "f=" + strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(base64.StdEncoding.EncodeToString(txt[:44_000]))},
		"json base64(base64(texto))":  {"application/json", `{"f":"` + base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(txt[:36_000]))) + `"}`},
	}
	for name, c := range cases {
		st := time.Now()
		d := f.g.Check(withBody(f.own("POST", "/v1/files/up"), c.ct, []byte(c.body)))
		t.Logf("%-28s %6d bytes: %v %d %q (%v)", name, len(c.body), d.Forward, d.Status, d.Reason, time.Since(st))
	}
	// pior caso: 32 KiB de cabeçalho e 64 KiB de corpo cheios de candidatos distintos
	var hb, bb strings.Builder
	for i := 0; hb.Len() < 30_000; i++ {
		fmt.Fprintf(&hb, "%sa.%s.%%%02x,", strconv.Itoa(i), base64.RawURLEncoding.EncodeToString([]byte(`{"x":"`+strconv.Itoa(i)+`A"}`)), i%256)
	}
	for i := 0; bb.Len() < 65_000; i++ {
		fmt.Fprintf(&bb, "%sa.%s.\\u0041%%41 ", strconv.Itoa(i), base64.RawURLEncoding.EncodeToString([]byte(`{"y":"`+strconv.Itoa(i)+`B"}`)))
	}
	r := withBody(f.own("POST", "/v1/files/up"), "application/json", []byte(bb.String()))
	r.Headers["x-junk"] = []string{hb.String()}
	st := time.Now()
	for range 20 {
		f.g.Check(r)
	}
	t.Logf("pior caso: %v por pedido", time.Since(st)/20)
}

// R4-10. O gate escolhe a rota (e o modo) pelo método da linha de pedido; Rails (Rack::MethodOverride: _method no
// formulário), Laravel (_method), Spring (HiddenHttpMethodFilter: _method), Express (method-override:
// X-HTTP-Method-Override) executam o método sobrescrito. "Não sei qual método o backend executa" vira o modo da
// rota de POST.
func TestHiddenMoreMethodOverrideSelectsLaxRoute(t *testing.T) {
	idp, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk := pubJWK(idp)
	jwk["kid"], jwk["use"], jwk["alg"] = "idp-1", "sig", "ES256"
	now := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	raw, _ := json.Marshal(map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         map[string]any{"issuer": "https://idp.example.com", "audience": "api", "jwks": map[string]any{"keys": []any{jwk}}},
		"defaultOrigin": chOrigin,
		"routes": []any{
			map[string]any{"id": "delete", "match": "/v1/items/**", "methods": []any{"DELETE"}, "backend": "items", "require": "dpop"},
			map[string]any{"id": "items", "match": "/v1/items/**", "methods": []any{"GET", "POST"}, "backend": "items", "require": "dpop", "mode": "off",
				"owner": "team", "setAt": "2027-01-14T08:00:00Z", "expiresAt": "2027-01-28T08:00:00Z", "changedBy": "maintainer@example.com"},
		},
	})
	cfg, err := ParseConfig(string(raw), now, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g := New(cfg, clock, server.NewMemoryReplayCache(clock), &MemoryRegistry{}, server.AssertionKey{Kid: "k", Priv: priv})
	if d := g.Check(bare("DELETE", "/v1/items/7")); d.Forward {
		t.Fatalf("controle DELETE sem credencial passou")
	}
	r := bare("POST", "/v1/items/7")
	r.Headers["x-http-method-override"] = []string{"DELETE"}
	if d := g.Check(r); d.Forward {
		t.Errorf("POST + X-HTTP-Method-Override: DELETE sem credencial: passou pela rota %s/%s (%s)", d.RouteID, d.Mode, d.Kind)
	}
	r = withBody(bare("POST", "/v1/items/7"), "application/x-www-form-urlencoded", []byte("_method=DELETE"))
	if d := g.Check(r); d.Forward {
		t.Errorf("POST _method=DELETE sem credencial: passou pela rota %s/%s (%s)", d.RouteID, d.Mode, d.Kind)
	}
}
