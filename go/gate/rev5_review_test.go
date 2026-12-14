// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

// Revisão 5 (independente, adversarial). Cada teste FALHA enquanto o achado existir. Reusa o r4fix de
// hidden_token_more_test.go (rotas /v1/accounts/** dpop+device e /v1/files/** dpop; user-1 tem aparelho d1).

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// r5 é o r4 com o JWKS do IdP fora do ar (nunca carregou) quando jwksDown.
func r5(t *testing.T, mode string, jwksDown bool) *r4fix {
	t.Helper()
	f := r4(t, mode, false)
	if !jwksDown {
		return f
	}
	cfg := f.g.cfg.Load()
	clock := func() time.Time { return f.now }
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.g = NewWith(cfg, clock, server.NewMemoryReplayCache(clock), f.reg, server.AssertionKey{Kid: "k", Priv: priv},
		Options{Observer: NewObserver(f.reg, 16), JwksFetch: func() (string, error) { return "", errors.New("idp fora") }})
	return f
}

// proofFor monta a prova DPoP de key para tok.
func (f *r4fix) proofFor(key *ecdsa.PrivateKey, method, path, tok string) string {
	htu := chOrigin + strings.SplitN(path, "?", 2)[0]
	return sign(key, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": pubJWK(key)},
		map[string]any{"jti": fmt.Sprintf("jti5-%08d", f.jti.Add(1)), "htm": method, "htu": htu, "iat": f.now.Unix(), "ath": server.Ath(tok)})
}

// R5-1. Cookie em pedaços: o gate junta os valores de TODOS os cookies na ordem em que vieram. Os leitores reais
// juntam pelo nome (supabase combineChunks lê "<nome>.0", "<nome>.1"...; ASP.NET ChunkingCookieManager lê
// "<nome>C1", "<nome>C2"...), não pela posição. Basta outro cookie entre os pedaços (o navegador ordena por
// caminho e criação, não por nome) com os pedaços fora de ordem para o token vinculado sumir da varredura.
func TestRev5ChunkedCookieOutOfOrderHidesBoundToken(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		cut := len(victim) / 2
		ctl := f.base(mode, "GET", "/v1/files/x")
		ctl.Headers["cookie"] = []string{"at.0=" + victim[:cut] + "; at.1=" + victim[cut:]}
		if d := f.g.Check(ctl); d.Forward {
			t.Fatalf("%s controle (pedaços em ordem e juntos) passou", mode)
		}
		for name, c := range map[string]string{
			"supabase .1 antes de .0": "at.1=" + victim[cut:] + "; at.0=" + victim[:cut],
			"ASP.NET C2 antes de C1":  "at=chunks-2; atC2=" + victim[cut:] + "; atC1=" + victim[:cut],
		} {
			r := f.base(mode, "GET", "/v1/files/x")
			r.Headers["cookie"] = []string{c}
			if d := f.g.Check(r); d.Forward {
				t.Errorf("%s cookie em pedaços %s com o token cnf da vítima: passou (%s %q)", mode, name, d.Kind, d.Reason)
			}
		}
	}
}

// R5-2. JSON em UTF-7. body-parser (Express) só exige que o charset comece com "utf-" e decodifica com
// iconv-lite, que suporta utf-7: "+AC4-" vira ".". O gate tira NULs (UTF-16/32) mas não decodifica UTF-7; sem ".",
// scanJWTs não vê JWT e a sequência inteira (letras, "+", "-") não é base64 válido.
func TestRev5UTF7JSONBodyHidesBoundToken(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		plain := []byte(`{"token":"` + victim + `"}`)
		if d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/upload"), "application/json", plain)); d.Forward {
			t.Fatalf("%s controle JSON utf-8 passou", mode)
		}
		utf7 := []byte(`{"token":"` + strings.ReplaceAll(victim, ".", "+AC4-") + `"}`)
		d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/upload"), "application/json; charset=utf-7", utf7))
		if d.Forward {
			t.Errorf("%s POST json charset=utf-7 {token:<cnf vítima com . = +AC4->}: passou (%s %q)", mode, d.Kind, d.Reason)
		}
	}
}

// R5-3. Content-Encoding: deflate em HTTP é zlib (RFC 9110 §8.4.1.2); body-parser usa zlib.createInflate(),
// requests/curl/Node mandam zlib. O gate abre com flate.NewReader (deflate cru), falha e marca o corpo como
// "não inspecionado"; br (body-parser >= 1.20.3 descomprime) nem é tentado. Em enforce "não inspecionado" é
// ignorado: o atacante com a própria credencial válida leva o token vinculado da vítima no corpo que o backend lê.
// O mesmo corpo em gzip é recusado (token.OUTSIDE_AUTHORIZATION). (br real não foi testado: sem codificador na
// biblioteca padrão; o caminho do código é o mesmo do "x-none" abaixo.)
func TestRev5UndecodableContentEncodingSkipsBodyScanInEnforce(t *testing.T) {
	f := r4(t, "enforce", false)
	victim := f.tok("user-1", f.dev)
	js := []byte(`{"access_token":"` + victim + `"}`)
	var gz, zl bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write(js)
	_ = gw.Close()
	zw := zlib.NewWriter(&zl)
	_, _ = zw.Write(js)
	_ = zw.Close()
	if d := f.g.Check(withBody(f.own("POST", "/v1/files/upload"), "application/json", gz.Bytes(), "content-encoding", "gzip")); d.Forward {
		t.Fatalf("controle gzip passou")
	}
	d := f.g.Check(withBody(f.own("POST", "/v1/files/upload"), "application/json", zl.Bytes(), "content-encoding", "deflate"))
	if d.Forward {
		t.Errorf("enforce, credencial do atacante + corpo deflate (zlib) {access_token:<cnf vítima>}: passou (%s %q)", d.Kind, d.Reason)
	}
	// PHP, Go net/http e Rack ignoram Content-Encoding no pedido e leem o corpo cru como formulário. Basta declarar
	// uma codificação que o gate não abre (ou gzip com corpo que não é gzip): o corpo inteiro, recebido, nem é varrido.
	form := []byte("access_token=" + victim)
	if d := f.g.Check(withBody(f.own("POST", "/v1/files/upload"), "application/x-www-form-urlencoded", form)); d.Forward {
		t.Fatalf("controle form cru passou")
	}
	for _, enc := range []string{"gzip", "br", "x-none"} {
		d := f.g.Check(withBody(f.own("POST", "/v1/files/upload"), "application/x-www-form-urlencoded", form, "content-encoding", enc))
		if d.Forward {
			t.Errorf("enforce, credencial do atacante + Content-Encoding: %s com o form cru access_token=<cnf vítima>: passou (%s %q)", enc, d.Kind, d.Reason)
		}
	}
}

// R5-4 (regressão). O mesmo erro de formato do deflate recusa, em monitor e off, um pedido legítimo pequeno com
// corpo JSON deflate (zlib), inteiro e sem token nenhum: o gate não consegue abrir o que todo cliente manda.
func TestRev5LegitZlibDeflateBodyRefusedInMonitor(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := r4(t, mode, false)
		var zl bytes.Buffer
		zw := zlib.NewWriter(&zl)
		_, _ = zw.Write([]byte(`{"name":"ana","items":[1,2,3]}`))
		_ = zw.Close()
		d := f.g.Check(withBody(bare("POST", "/v1/files/upload"), "application/json", zl.Bytes(), "content-encoding", "deflate"))
		if !d.Forward {
			t.Errorf("%s: JSON pequeno, inteiro, deflate (zlib), sem token: recusado (%d %q)", mode, d.Status, d.Reason)
		}
	}
}

// R5-5. Method override no corpo multipart e JSON. methodOverrides só procura _method em corpo com "form" no
// content-type e o lê como urlencoded: em multipart/form-data (formulário Rails com upload e PATCH/DELETE, o caso
// mais comum de _method) não acha nada; em JSON, Laravel troca o bag do POST pelo JSON (Request::createFromBase) e
// o Symfony lê _method dali. O backend executa DELETE pela rota em off.
func TestRev5MethodOverrideInMultipartAndJSONBody(t *testing.T) {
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
	if d := g.Check(withBody(bare("POST", "/v1/items/7"), "application/x-www-form-urlencoded", []byte("_method=DELETE"))); d.Forward {
		t.Fatalf("controle form _method=DELETE passou")
	}
	mp := "--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\ndelete\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhi\r\n--b--\r\n"
	if d := g.Check(withBody(bare("POST", "/v1/items/7"), "multipart/form-data; boundary=b", []byte(mp))); d.Forward {
		t.Errorf("POST multipart com _method=delete (Rails/Laravel/Spring): passou pela rota %s/%s (%s)", d.RouteID, d.Mode, d.Kind)
	}
	if d := g.Check(withBody(bare("POST", "/v1/items/7"), "application/json", []byte(`{"_method":"DELETE"}`))); d.Forward {
		t.Errorf("POST JSON {\"_method\":\"DELETE\"} (Laravel): passou pela rota %s/%s (%s)", d.RouteID, d.Mode, d.Kind)
	}
}

// R5-6. Corpo parcial com Content-Type sem tipo de mídia (";charset=utf-8"). bodyCanCarryToken só trata como
// "pode ter token" o content-type vazio ou com form/json/multipart. Rack (Rails, Sinatra) tira o media_type
// dividindo em ";" e, para POST com media_type nil, lê o corpo como formulário (Rack::Request#form_data?). É o
// "tipo desconhecido" da regra de corpo não inspecionado; passa em monitor e off com o token depois dos 64 KiB.
func TestRev5PartialBodyWithBareParamsContentTypePasses(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		form := []byte("pad=" + strings.Repeat("a", 70_000) + "&access_token=" + victim)
		r := withBody(bare("POST", "/v1/files/upload"), "", form)
		delete(r.Headers, "content-type")
		r.Body, r.BodySeen = form[:65536], false
		if d := f.g.Check(r); d.Forward {
			t.Fatalf("%s controle (sem content-type) passou", mode)
		}
		for _, ct := range []string{"; charset=utf-8", "application/x-unknown"} {
			r := withBody(bare("POST", "/v1/files/upload"), ct, form)
			r.Body, r.BodySeen = form[:65536], false
			if d := f.g.Check(r); d.Forward {
				t.Errorf("%s POST corpo parcial content-type %q, access_token=<cnf vítima> depois de 64 KiB: passou (%s %q)", mode, ct, d.Kind, d.Reason)
			}
		}
	}
}

// R5-7 (regressão). Corpo gzip legítimo e inteiro, em enforce, com credencial válida, recusado com
// request.TOO_LARGE_TO_INSPECT porque descomprime para mais de 256 KiB (JSON repetitivo comprime ~50x; é para isso
// que o cliente comprime). O mesmo JSON sem compressão, acima de 64 KiB, chega parcial e passa em enforce.
func TestRev5LegitGzipBodyRefusedInEnforce(t *testing.T) {
	f := r4(t, "enforce", false)
	var rows []string
	for i := range 6000 {
		rows = append(rows, fmt.Sprintf(`{"id":%d,"name":"item %d","price":"10.00","tags":["a","b"]}`, i, i))
	}
	js := []byte("[" + strings.Join(rows, ",") + "]")
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write(js)
	_ = gw.Close()
	if gz.Len() > 65536 {
		t.Fatalf("o corpo comprimido deveria caber em 64 KiB: %d", gz.Len())
	}
	r := withBody(f.own("POST", "/v1/files/bulk"), "application/json", js)
	r.Body, r.BodySeen = js[:65536], false
	if d := f.g.Check(r); !d.Forward {
		t.Fatalf("controle: o mesmo JSON sem compressão (parcial) foi recusado: %q", d.Reason)
	}
	d := f.g.Check(withBody(f.own("POST", "/v1/files/bulk"), "application/json", gz.Bytes(), "content-encoding", "gzip"))
	if !d.Forward {
		t.Errorf("enforce, prova válida, JSON gzip de %d bytes (%d descomprimido) inteiro: recusado (%d %q)", gz.Len(), len(js), d.Status, d.Reason)
	}
}

// R5-8. JWKS fora do ar, modo off, rota com aparelho. Um token NÃO verificado com sub da vítima (que tem aparelho)
// e prova de uma chave qualquer é indisponível (o laço dos sujeitos: "sujeito não verificado que tem aparelho, e a
// prova não é de um aparelho dele ... não passa em modo nenhum"). Basta pôr no token forjado um cnf com a chave do
// próprio atacante: e.bound vira true pelo cnf não verificado, o laço pula o sujeito (continue) e a exceção do off
// (token com cnf e a própria prova) deixa passar. O token nem tem assinatura válida.
func TestRev5JWKSDownForgedSelfCnfPassesOffOnDeviceRoute(t *testing.T) {
	f := r5(t, "off", true)
	forge := func(cnf bool) string {
		c := map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": "user-1", "iat": f.now.Unix(), "exp": f.now.Unix() + 600}
		if cnf {
			jkt, _ := server.Thumbprint(pubJWK(f.atk))
			c["cnf"] = map[string]any{"jkt": jkt}
		}
		bogus, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return sign(bogus, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"}, c)
	}
	req := func(tok, scheme string) *CheckRequest {
		r := bare("GET", "/v1/accounts/me")
		r.Headers["authorization"] = []string{scheme + " " + tok}
		r.Headers["dpop"] = []string{f.proofFor(f.atk, "GET", "/v1/accounts/me", tok)}
		return r
	}
	if d := f.g.Check(req(forge(false), "Bearer")); d.Forward {
		t.Fatalf("controle: token forjado sem cnf, sub da vítima, JWKS fora: passou (%s %q)", d.Kind, d.Reason)
	}
	if d := f.g.Check(req(forge(true), "DPoP")); d.Forward {
		t.Errorf("off, JWKS fora: token forjado (assinatura de chave qualquer) sub=user-1 cnf=<chave do atacante> + prova do atacante: passou (%s %q)", d.Kind, d.Reason)
	}
}

// R5-9. O laço dos sujeitos (passo 5) pula todo sujeito quando e.bound já é true ("if e.bound || ... continue").
// Os sujeitos dos tokens fora do Authorization (cookie, outro cabeçalho, corpo) só são levados ao cadastro para
// isso; quem já chega vinculado (o próprio aparelho cadastrado e o próprio token com cnf) não tem nenhum deles
// conferido. Um usuário comum com aparelho leva no cookie um token sem cnf da vítima (que tem aparelho; token de
// outro cliente dela, ex. o SPA) e passa em enforce; sem a credencial própria, o mesmo cookie é recusado.
func TestRev5OwnBoundCredentialSkipsStraySubjectCheck(t *testing.T) {
	f := r4(t, "enforce", false)
	atkJKT, _ := server.Thumbprint(pubJWK(f.atk))
	f.devs.Devices = append(f.devs.Devices, &server.DeviceRecord{DeviceID: "d-atk", Subject: "attacker", RegisteredJKTs: []string{atkJKT}, Active: true})
	victimUnbound := f.tok("user-1", nil)
	if d := f.g.Check(f.own("GET", "/v1/accounts/me")); !d.Forward {
		t.Fatalf("controle: atacante com o próprio aparelho recusado: %s %q", d.Kind, d.Reason)
	}
	for _, m := range []string{"monitor", "off"} {
		g := r4(t, m, false)
		r := bare("GET", "/v1/accounts/me")
		r.Headers["cookie"] = []string{"legacy_at=" + g.tok("user-1", nil)}
		if d := g.g.Check(r); d.Forward {
			t.Fatalf("controle %s: cookie com token sem cnf da vítima, sem credencial: passou (%s %q)", m, d.Kind, d.Reason)
		}
	}
	r := f.own("GET", "/v1/accounts/me")
	r.Headers["cookie"] = []string{"legacy_at=" + victimUnbound}
	if d := f.g.Check(r); d.Forward {
		t.Errorf("enforce, aparelho do atacante + cookie com token sem cnf de user-1 (que tem aparelho): passou (%s %q); o sujeito user-1 nem foi ao cadastro", d.Kind, d.Reason)
	}
}

// R5-10 (regressão). Corpo JSON legítimo de ~40 KiB, inteiro, em enforce com credencial válida, recusado com
// request.TOO_LARGE_TO_INSPECT: um lote de eventos serializado duas vezes como texto (webhook que embrulha JSON em
// JSON) com URLs percent-codificadas. Cada decodificação (percent, escape JSON, de novo) entra no orçamento de
// 256 KiB, e o texto se multiplica ~6x. O mesmo pedido acima de 64 KiB chega parcial e passa.
func TestRev5LegitNestedJSONBodyExceedsScanBudget(t *testing.T) {
	f := r4(t, "enforce", false)
	var evs []map[string]any
	for i := range 200 {
		evs = append(evs, map[string]any{"type": "pageview", "url": fmt.Sprintf("https://shop.example.com/search?q=red%%20shoes&page=%d", i),
			"ref": "https://www.google.com/url?q=https%3A%2F%2Fshop.example.com%2F"})
	}
	inner, _ := json.Marshal(evs)
	mid, _ := json.Marshal(map[string]any{"batch": string(inner)})
	outer, _ := json.Marshal(map[string]any{"event": string(mid), "source": "webhook"})
	d := f.g.Check(withBody(f.own("POST", "/v1/files/events"), "application/json", outer))
	if !d.Forward {
		t.Errorf("enforce, prova válida, JSON legítimo de %d bytes inteiro: recusado (%d %q)", len(outer), d.Status, d.Reason)
	}
}

// R5-11. Basic com um byte que não é UTF-8 (ou um caractere de controle) no usuário. decodeB64Text só aceita o
// decodificado se for UTF-8 válido sem controle; um único byte Latin-1 (0xE9, "é" em ISO-8859-1, a codificação
// padrão de Basic em muitos servidores) descarta o texto inteiro, e o token vinculado na senha nunca é varrido.
// Go r.BasicAuth() devolve os bytes crus; basic-auth (Node) decodifica e separa no ":"; o backend que aceita o
// token como senha (padrão "x-access-token:<token>") o recebe inteiro.
func TestRev5BasicWithNonUTF8UserHidesBoundToken(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		basic := func(user string) *CheckRequest {
			r := bare("GET", "/v1/files/x")
			r.Headers["authorization"] = []string{"Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+victim))}
			return r
		}
		if d := f.g.Check(basic("jos")); d.Forward {
			t.Fatalf("%s controle Basic jos:<token cnf> passou", mode)
		}
		for _, user := range []string{"jos\xe9", "\x01"} {
			if d := f.g.Check(basic(user)); d.Forward {
				t.Errorf("%s Basic base64(%q:<token cnf da vítima>): passou (%s %q)", mode, user, d.Kind, d.Reason)
			}
		}
	}
}

// R5-12. scanJWTs procura o começo do cabeçalho andando para trás a partir do primeiro ponto e testa no máximo 8
// posições com "e". Um cabeçalho de JWT com mais de 8 letras "e" no base64 (cabeçalho com x5c, a cadeia de
// certificados, que IdPs como ADFS/PingFederate e emissores de VC mandam; ou só um kid/x5t longo) esgota as 8
// tentativas dentro do próprio cabeçalho e o começo real nunca é testado: o token com cnf fora do Authorization
// (cookie, query, corpo) nunca é achado. O cabeçalho é do IdP: não depende do atacante, só da sorte do emissor.
func TestRev5LongJWTHeaderHidesBoundTokenOutsideAuthorization(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		jkt, _ := server.Thumbprint(pubJWK(f.dev))
		claims := map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": "user-1", "iat": f.now.Unix(),
			"exp": f.now.Unix() + 600, "cnf": map[string]any{"jkt": jkt}}
		chain := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("certificate DER bytes, issuer=example CA "), 20))
		victim := sign(f.idp, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1", "x5c": []any{chain}}, claims)
		head, _, _ := strings.Cut(victim, ".")
		if n := strings.Count(head[1:], "e"); n < 8 {
			t.Fatalf("o cabeçalho do teste tem só %d \"e\" depois do primeiro caractere", n)
		}
		// o token é legítimo: no Authorization, com a prova do aparelho da vítima, passa em enforce
		if mode == "enforce" {
			r := bare("GET", "/v1/files/x")
			r.Headers["authorization"] = []string{"DPoP " + victim}
			r.Headers["dpop"] = []string{f.proofFor(f.dev, "GET", "/v1/files/x", victim)}
			if d := f.g.Check(r); !d.Forward {
				t.Fatalf("controle: o token com x5c no Authorization com a própria prova foi recusado: %q", d.Reason)
			}
		}
		r := f.base(mode, "GET", "/v1/files/x")
		r.Headers["cookie"] = []string{"at=" + victim}
		if d := f.g.Check(r); d.Forward {
			t.Errorf("%s cookie at=<token cnf da vítima com cabeçalho longo>: passou (%s %q)", mode, d.Kind, d.Reason)
		}
	}
}
