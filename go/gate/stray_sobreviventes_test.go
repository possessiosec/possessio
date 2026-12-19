// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf16"
)

// Condições do stray.go que o estudo de mutação do gate achou sem teste: com a linha apagada ou trocada, a suíte
// seguia verde. Cada teste fixa a condição pelo que ela garante, não pela forma do código.

// Corpo comprimido cortado no meio, com charset que o gate lê: o que não abriu inteiro é corpo não inspecionado.
func TestTruncatedCompressedBodyIsNotInspected(t *testing.T) {
	h := map[string][]string{"content-type": {"application/x-www-form-urlencoded"}, "content-encoding": {"gzip"}}
	whole := gz(compressedPad + "a=1")
	if _, unknown := strayBody(whole, h); unknown {
		t.Fatal("controle: gzip inteiro tratado como não inspecionado")
	}
	if _, unknown := strayBody(whole[:len(whole)/2], h); !unknown {
		t.Error("gzip cortado no meio, charset conhecido: tratado como inspecionado")
	}
}

// Mais de quatro camadas de codificação não são abertas, mesmo quando cada uma é gzip válido; quatro abrem.
func TestDecodeBodyStopsAfterFourLayers(t *testing.T) {
	body := []byte("a=1")
	for range 4 {
		body = gz(string(body))
	}
	if p, ok := decodeBody(body, []string{"gzip", "gzip", "gzip", "gzip"}); !ok || string(p) != "a=1" {
		t.Fatalf("controle: quatro camadas: %q inteiro=%v", p, ok)
	}
	five := gz(string(body))
	if p, ok := decodeBody(five, []string{"gzip", "gzip", "gzip", "gzip", "gzip"}); ok || p != nil {
		t.Errorf("cinco camadas de gzip válido abertas: %q inteiro=%v", p, ok)
	}
}

// O custo que a varredura informa é o que ela tirou do saldo do pedido: os bytes batem, e os passos informados não
// ficam abaixo dos que já foram descontados. Os testes de escala e de folga medem por esses números; informar menos
// os deixaria verdes sem medir.
func TestReportedScanCostMatchesBudget(t *testing.T) {
	tok := "eyJhbGciOiJFUzI1NiJ9." + strings.Repeat("QUJD", 40) + ".c2ln"
	headers := map[string][]string{"cookie": {"a=" + tok + "; b=" + base64.StdEncoding.EncodeToString([]byte(tok))}}
	w := newWorkBudget()
	st := strayTokensIn("/v1/x?q="+tok, headers, w)
	if charged := maxRequestWork - w.left; charged == 0 || st.work != charged {
		t.Errorf("caminho e cabeçalhos: informa %d bytes, descontou %d", st.work, charged)
	}
	if booked := maxRequestSteps - w.steps; booked == 0 || st.steps < booked {
		t.Errorf("caminho e cabeçalhos: informa %d passos, descontou %d", st.steps, booked)
	}
	bw := newWorkBudget()
	h := map[string][]string{"content-type": {"application/x-www-form-urlencoded"}, "content-encoding": {"gzip"}}
	bd, _ := strayBodyIn(gz(compressedPad+"x="+tok), h, bw)
	if charged := maxRequestWork - bw.left; charged == 0 || bd.work != charged {
		t.Errorf("corpo: informa %d bytes, descontou %d", bd.work, charged)
	}
	if booked := maxRequestSteps - bw.steps; booked == 0 || bd.steps < booked {
		t.Errorf("corpo: informa %d passos, descontou %d", bd.steps, booked)
	}
}

// Devolver a vaga duas vezes não solta a vaga de outro pedido.
func TestLeaveTwiceKeepsAnotherRequestsSlot(t *testing.T) {
	slow := make(chan struct{}, 2)
	w := &workBudget{left: maxRequestWork, steps: maxRequestSteps - 2*slowSteps, slow: slow}
	if !w.enter() || !w.held {
		t.Fatal("controle: busca cara sem vaga, com a fila vazia")
	}
	slow <- struct{}{} // a vaga de outro pedido
	w.leave()
	w.leave()
	if len(slow) != 1 {
		t.Errorf("depois de devolver duas vezes: %d vagas ocupadas, quero 1 (a do outro pedido)", len(slow))
	}
}

// Depois da recusa por tamanho, um texto novo não é lido nem gasta saldo.
func TestTextAfterRefusalSpendsNothing(t *testing.T) {
	sc := newScanner(newWorkBudget())
	sc.tooLarge = true
	sc.text("eyJhbGciOiJFUzI1NiJ9."+strings.Repeat("QUJD", 40)+".c2ln", 0)
	if sc.steps != 0 || sc.used != 0 || sc.found {
		t.Errorf("texto lido depois da recusa: %d passos, %d bytes, achou=%v", sc.steps, sc.used, sc.found)
	}
}

// loose cobra cada leitura que faz: o laço sobre o texto e os de looseText, duas vezes o texto por leitura.
func TestLooseChargesEveryReading(t *testing.T) {
	for _, c := range []struct {
		text     string
		readings int
	}{{strings.Repeat("!", 1000), 1}, {strings.Repeat("!-", 500), 2}, {strings.Repeat("!-+", 300), 4}} {
		sc := newScanner(unbounded())
		sc.loose(c.text, 1)
		if want := 2 * c.readings * len(c.text); sc.steps < want {
			t.Errorf("%d leituras de %d bytes: %d passos, quero ao menos %d", c.readings, len(c.text), sc.steps, want)
		}
	}
}

// Os decodificadores contam todo o texto que andam: o escape \uXXXX são seis bytes; o trecho UTF-7 é lido, passa
// pelo base64 e pelo UTF-16 (ao menos duas vezes o tamanho).
func TestDecoderStepsCoverDecodeWork(t *testing.T) {
	esc := strings.Repeat(`\u0041`, 100)
	var n int
	if d := jsonUnescapeN(esc, &n); d != strings.Repeat("A", 100) || n < len(esc) {
		t.Errorf("JSON: %q em %d passos para %d bytes", d, n, len(esc))
	}
	units := utf16.Encode([]rune("ABCDEFGHIJKL"))
	raw := make([]byte, 0, 2*len(units))
	for _, u := range units {
		raw = binary.BigEndian.AppendUint16(raw, u)
	}
	seg := "+" + base64.RawStdEncoding.EncodeToString(raw) + "-"
	text := strings.Repeat(seg, 20)
	n = 0
	if d := utf7DecodeN(text, &n); d != strings.Repeat("ABCDEFGHIJKL", 20) || n < 2*len(text) {
		t.Errorf("UTF-7: %q em %d passos para %d bytes", d, n, len(text))
	}
}

// scanJWTs cobra a decodificação do cabeçalho de cada início que tenta e as duas leituras das claims (cnf ambíguo e
// claims) de cada candidato com cabeçalho JSON. Três textos do mesmo tamanho: cabeçalho JSON, cabeçalho que começa
// em "e" e não é JSON, e cabeçalho que não começa em "e".
func TestJWTScanChargesHeaderAndClaims(t *testing.T) {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	hdr := enc(map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"})
	rest := "." + enc(map[string]any{"sub": "user-1", "cnf": map[string]any{"jkt": "abc"}}) + "." + strings.Repeat("c2ln", 16)
	steps := func(h string) int {
		sc := newScanner(unbounded())
		sc.scanJWTs(h + rest)
		return sc.steps
	}
	if !strings.HasPrefix(hdr, "ey") || strings.Contains(hdr[1:], "ey") || strings.Contains(hdr[1:], "ew") {
		t.Fatalf("cabeçalho de teste com outro início de JWT dentro: %s", hdr)
	}
	jsonHdr := steps(hdr)
	notJSON := steps("e" + strings.Repeat("A", len(hdr)-1))
	noStart := steps(strings.Repeat("A", len(hdr)))
	if d := notJSON - noStart; d < len(hdr) {
		t.Errorf("decodificação do cabeçalho: %d passos a mais, quero ao menos %d", d, len(hdr))
	}
	if cand := len(hdr + rest); jsonHdr-notJSON < 2*cand {
		t.Errorf("leitura das claims: %d passos a mais, quero ao menos %d", jsonHdr-notJSON, 2*cand)
	}
}

// Na query o "+" é espaço e o sinal de mais vem como "%2B". Token em base64 duas vezes, com um "~" na camada de
// dentro (os decodificadores tolerantes o pulam; na camada de fora ele vira um "+" no meio do token) e um espaço ("+")
// também no meio da camada de fora. Desfeitos juntos, o espaço e o sinal de mais viram o mesmo "+" e nenhum
// alinhamento lê o token; só a leitura que troca o "+" por espaço antes de desfazer o "%2B" o acha.
func TestQueryPlusAsSpaceAndEscapedPlusAreReadApart(t *testing.T) {
	inner := base64.StdEncoding.EncodeToString([]byte(jwtWith(`{"sub":"a","cnf":{"jkt":"x"}}`)))
	p := len(inner) / 2
	p += (2 - p%3 + 3) % 3 // o "~" na posição 2 de um grupo de três: o quarto sextante do grupo é 62, um "+"
	inner = inner[:p] + "~" + inner[p:]
	outer := base64.StdEncoding.EncodeToString([]byte(inner))
	plus := p/3*4 + 3
	if outer[plus] != '+' {
		t.Fatalf("o caso precisa de um sinal de mais no meio da camada de fora: %s", outer)
	}
	esc := strings.NewReplacer("+", "%2B", "=", "%3D", "/", "%2F")
	space := plus + 9
	q := esc.Replace(outer[:space]) + "+" + esc.Replace(outer[space:])
	f := r4(t, "monitor", false)
	if d := f.g.Check(bare("GET", "/v1/files/a?t="+q)); d.Forward || d.Reason != "token.OUTSIDE_AUTHORIZATION" {
		t.Errorf("token em base64 duas vezes, com espaço e sinal de mais na query: %+v", d)
	}
}

// As leituras do loose, uma por alfabeto e por caractere pulado. O texto de um JWT em base64 não tem "+", "/", "-"
// nem "_" (só "~", ">" e "?" os produzem): para um desses cair no meio do token, o caso põe ruído na camada de dentro
// de um base64 duplo, ou o próprio caractere no meio do texto.
func TestLooseReadsEachAlphabetAndSkip(t *testing.T) {
	jwt := jwtWith(`{"sub":"a","cnf":{"jkt":"x"}}`)
	// twice: base64 de dentro com "~" no meio (pulado pelos decodificadores), codificado de novo com enc; o "~" vira
	// o caractere 62 do alfabeto de fora no meio do token.
	twice := func(enc *base64.Encoding, want byte) string {
		inner := base64.StdEncoding.EncodeToString([]byte(jwt))
		p := len(inner) / 2
		p += (2 - p%3 + 3) % 3
		inner = inner[:p] + "~" + inner[p:]
		out := enc.EncodeToString([]byte(inner))
		if out[p/3*4+3] != want {
			t.Fatalf("o caso precisa de %q no meio da camada de fora: %s", want, out)
		}
		return out
	}
	plain := base64.StdEncoding.EncodeToString([]byte(jwt))
	if strings.ContainsAny(plain, "+/-_") {
		t.Fatalf("base64 de um JWT com caractere fora das letras: %s", plain)
	}
	mid := len(plain) / 2
	for name, r := range map[string]*CheckRequest{
		// Node lê "-" e "_" como 62 e 63
		"base64url, \"-\" no meio": withCookie(bare("GET", "/v1/files/a"), "s="+twice(base64.URLEncoding, '-')),
		// Node e PHP leem "+" como 62 fora da query e do formulário
		"base64, \"+\" no meio": withCookie(bare("GET", "/v1/files/a"), "s="+twice(base64.StdEncoding, '+')),
		// PHP pula "-" e "_"
		"\"-\" pulado no meio": withCookie(bare("GET", "/v1/files/a"), "s="+plain[:mid]+"-"+plain[mid:]),
		"\"_\" pulado no meio": withCookie(bare("GET", "/v1/files/a"), "s="+plain[:mid]+"_"+plain[mid:]),
		// na query o "+" é espaço, que todos pulam
		"espaço no meio, na query": bare("GET", "/v1/files/a?t="+plain[:mid]+"+"+plain[mid:]),
	} {
		f := r4(t, "monitor", false)
		if d := f.g.Check(r); d.Forward || d.Reason != "token.OUTSIDE_AUTHORIZATION" {
			t.Errorf("%s: %+v", name, d)
		}
	}
}
