// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Cada teste fixa uma checagem que podia ser apagada ou trocada no código sem que nenhum teste, modelo ou bateria visse.

type panicOwners struct{ SessionOwners }

func TestPanicIsARefusalWithAReason(t *testing.T) {
	for _, mode := range allModes {
		f := owning(t, mode)
		f.g.owners = panicOwners{}
		d := f.g.Check(withCookie(userReq(f, "GET", freshPath()), "PHPSESSID=x1"))
		if d.Forward || d.Status != 503 || d.Reason != "unavailable.INTERNAL" {
			t.Errorf("%s: %+v", mode, d)
		}
	}
}

type passingSig struct{}

func (passingSig) Handle(*Context) (SignatureResult, error) { return SignatureResult{}, nil }

// Um caminho do módulo da assinatura que ele mesmo não atende é 404, nunca um pedido ao backend.
func TestBrowserSigPathsNeverReachTheBackend(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		f.g.bsig = passingSig{}
		d := f.g.Check(bare("GET", BrowserSigPrefix+"nao-existe"))
		if d.Forward || d.Status != 404 || d.Reason != "bsig.NOT_FOUND" {
			t.Errorf("%s: %+v", mode, d)
		}
	}
}

func TestUnreadableEncodingIsNeverComplete(t *testing.T) {
	plain := []byte("a=1")
	for name, encs := range map[string][]string{"desconhecida": {"br"}, "demais": {"gzip", "gzip", "gzip", "gzip", "gzip"}, "não é gzip": {"gzip"}} {
		if p, ok := decodeBody(plain, encs); ok || p != nil {
			t.Errorf("%s: %q inteiro=%v", name, p, ok)
		}
	}
}

func TestFormWithoutMediaTypeIsRead(t *testing.T) {
	for _, ct := range []string{" ; charset=utf-8", ";charset=utf-8", " "} {
		if st := bodyNames([]byte("access_token=opaco"), map[string][]string{"content-type": {ct}}); st.reason != "token.QUERY" {
			t.Errorf("%q: %q", ct, st.reason)
		}
	}
}

func TestAccessTokenNameSpellings(t *testing.T) {
	for _, n := range []string{"ACCESS_TOKEN", "Access.Token", "access_token%00x", "access%5Ftoken", "access_token[]"} {
		if !accessTokenName(n) {
			t.Errorf("%q é lido como access_token", n)
		}
	}
	for _, n := range []string{"access_tokens", "x%00access_token", "token"} {
		if accessTokenName(n) {
			t.Errorf("%q não é access_token", n)
		}
	}
}

func TestSixBitsIsBothAlphabets(t *testing.T) {
	for enc, skip := range map[*base64.Encoding]string{base64.RawStdEncoding: "-_", base64.RawURLEncoding: "+/"} {
		for c := range 256 {
			b, err := enc.DecodeString(string([]byte{byte(c & 255), 'A'}))
			if strings.IndexByte(skip, byte(c&255)) >= 0 || c == '\r' || c == '\n' {
				continue
			}
			if got := sixBits[c]; (err == nil) != (got < 64) || err == nil && b[0] != got<<2 {
				t.Errorf("%q: %d", byte(c&255), got)
			}
		}
	}
}

func TestDecodingStopsAtTheDepthLimit(t *testing.T) {
	v := base64.RawStdEncoding.EncodeToString([]byte(`{"t":"` + jwtWith(`{"sub":"a","cnf":{"jkt":"x"}}`) + `"}`))
	for depth, want := range map[int]bool{0: true, maxDecodeDepth - 1: true, maxDecodeDepth: false} {
		sc := newScanner(newWorkBudget())
		sc.text(v, depth)
		if sc.found != want {
			t.Errorf("camada %d: achou=%v, quero %v", depth, sc.found, want)
		}
	}
}

func jwtWith(claims string) string {
	e := base64.RawURLEncoding
	return e.EncodeToString([]byte(`{"alg":"ES256"}`)) + "." + e.EncodeToString([]byte(claims)) + ".c2ln"
}

// Um token colado a letras do mesmo alfabeto é achado, com o cabeçalho JSON compacto ou com quebra de linha.
func TestTokenGluedToAPrefixIsFound(t *testing.T) {
	e := base64.RawURLEncoding
	for _, h := range []string{`{"alg":"ES256"}`, "{\n\"alg\":\"ES256\"}"} {
		tok := e.EncodeToString([]byte(h)) + "." + e.EncodeToString([]byte(`{"cnf":{"jkt":"x"}}`)) + ".c2ln"
		for _, prefix := range []string{"", "abc", "v1-", "e", "ee"} {
			sc := newScanner(newWorkBudget())
			sc.text(prefix+tok, maxDecodeDepth)
			if !sc.found {
				t.Errorf("%q colado a %q não foi achado", h[:3], prefix)
			}
		}
	}
}

func TestJSONHeaderNeedsToDecode(t *testing.T) {
	for seg, want := range map[string]bool{"eyJhIjoxfQ": true, "e": false, "eyJh!": false, "eyJh": false} {
		if jsonHeader(seg) != want {
			t.Errorf("%q: quero %v", seg, want)
		}
	}
}

// Leituras que backends reais fazem (PHP, Node, Python e Java no laboratório deploy/lab/decoders) e que escondiam o
// token do gate: cada linha põe o token, em base64 com caracteres pulados, num lugar diferente do pedido.
func TestTolerantReadingInEveryPlace(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("a~>" + jwtWith(`{"sub":"a","cnf":{"jkt":"x"}}`))) // "a~>" põe "+" no base64
	if !strings.Contains(enc, "+") {
		t.Fatal("o caso precisa de um sinal de mais:", enc)
	}
	noisy := enc[:30] + "!" + enc[30:50] + "." + enc[50:]
	twice := base64.StdEncoding.EncodeToString([]byte(noisy))
	twice = twice[:41] + "*" + twice[41:]
	// "x:" + token em base64, sem o grupo em que o token começa: só sobra inteira a primeira letra dele
	bare64 := base64.StdEncoding.EncodeToString([]byte("user:" + jwtWith(`{"sub":"a","cnf":{"jkt":"x"}}`)))
	headless := base64.StdEncoding.EncodeToString([]byte("\xff\xfe\xfd" + bare64[6:]))
	esc := strings.NewReplacer("+", "%2B", "=", "%3D", "/", "%2F")
	for name, r := range map[string]*CheckRequest{
		"nome com ponto":           bare("GET", "/v1/files/a?x.y="+esc.Replace(enc)),
		"segmento do caminho":      bare("GET", "/v1/files/"+esc.Replace(noisy)),
		"nome na query":            bare("GET", "/v1/files/a?"+esc.Replace(noisy)),
		"segunda camada":           bare("GET", "/v1/files/a?t="+esc.Replace(twice)),
		"mais e espaço no valor":   bare("GET", "/v1/files/a?t=+"+esc.Replace(enc[:9])+"+"+esc.Replace(enc[9:])),
		"cookie em pedaços":        withCookie(bare("GET", "/v1/files/a"), "s.1="+noisy[40:]+"; s.0="+noisy[:40]),
		"primeira letra no grupo":  bare("GET", "/v1/files/a?t="+esc.Replace(headless)),
		"corpo de texto":           withBody(bare("POST", "/v1/files/a"), "text/plain", []byte(noisy)),
		"corpo em linhas":          withBody(bare("POST", "/v1/files/a"), "text/plain", []byte(enc[:31]+"\r\n"+enc[31:62]+"\r\n"+enc[62:])),
		"texto JSON, outra camada": withBody(bare("POST", "/v1/files/a"), "application/json", []byte(`{"a":["`+twice+`"]}`)),
	} {
		f := r4(t, "monitor", false)
		if d := f.g.Check(r); d.Forward || d.Reason != "token.OUTSIDE_AUTHORIZATION" {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

// gate.refuseUnseenBody: o cliente conforme com um corpo que o gate só viu em parte passa sem a opção (a regra de
// sempre) e é recusado com ela; corpo visto inteiro e corpo que não leva token não mudam.
func TestRefuseUnseenBodyReachesTheConformingClient(t *testing.T) {
	body := func(f *r4fix, ct string, seen bool) *CheckRequest {
		r := withBody(f.own("POST", "/v1/files/a"+freshPath()[len("/v1/files/"):]), ct, []byte("a=1"))
		r.BodySeen = seen
		return r
	}
	for _, mode := range allModes {
		for _, on := range []bool{false, true} {
			f := r4(t, mode, false)
			f.g.cfg.Load().RefuseUnseenBody = on
			if d := f.g.Check(body(f, "application/x-www-form-urlencoded", false)); d.Forward == on || on && (d.Status != 413 || d.Reason != "request.BODY_NOT_INSPECTED") {
				t.Errorf("%s, opção %v: %+v", mode, on, d)
			}
			if d := f.g.Check(body(f, "application/x-www-form-urlencoded", true)); !d.Forward {
				t.Errorf("%s, opção %v, visto inteiro: %+v", mode, on, d)
			}
			if d := f.g.Check(body(f, "image/png", false)); !d.Forward {
				t.Errorf("%s, opção %v, imagem: %+v", mode, on, d)
			}
		}
	}
}

// ST-1096: um campo _method depois de muitos outros ainda é visto: a busca não tem limite de quantos campos olha.
func TestMethodOverrideIsSeenAfterManyFields(t *testing.T) {
	var js, mp strings.Builder
	for i := range 1500 {
		fmt.Fprintf(&js, `"k%d":1,`, i)
	}
	for i := range 400 {
		fmt.Fprintf(&mp, "--b\r\nContent-Disposition: form-data; name=\"k%d\"\r\n\r\n1\r\n", i)
	}
	mp.WriteString("--b\r\ncontent-DISPOSITION: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--\r\n")
	for name, r := range map[string]*CheckRequest{
		"JSON":      withBody(bare("POST", "/v1/files/a"), "application/json", []byte("{"+js.String()+`"_method":"DELETE"}`)),
		"multipart": withBody(bare("POST", "/v1/files/a"), "multipart/form-data; boundary=b", []byte(mp.String())),
	} {
		if out, _ := methodOverrides(r); !slices.Equal(out, []string{"DELETE"}) {
			t.Errorf("%s: %q", name, out)
		}
	}
	access := withBody(bare("POST", "/v1/files/a"), "multipart/form-data; boundary=b", []byte(strings.Replace(mp.String(), "_method", "access_token", 1)))
	if st, _ := strayBody(access.Body, access.Headers); st.reason != "token.QUERY" {
		t.Errorf("access_token depois de 400 partes: %q", st.reason)
	}
	jsonAccess := withBody(bare("POST", "/v1/files/a"), "application/json", []byte("{"+js.String()+`"access_token":"x"}`))
	if st, _ := strayBody(jsonAccess.Body, jsonAccess.Headers); st.reason != "token.QUERY" {
		t.Errorf("access_token depois de 1.500 chaves JSON: %q", st.reason)
	}
}
