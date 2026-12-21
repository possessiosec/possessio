// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"testing"

	prng "possessiosec.com/possessio/go/internal/seeded"
)

// bodyLimit é o corpo que a borda entrega inteiro ao gate (with_request_body, max_request_bytes; adapter/core.InspectLimit).
const bodyLimit = 64 << 10

// randomBytes devolve n bytes pseudoaleatórios, sempre os mesmos para a mesma semente.
func randomBytes(seed uint64, n int) []byte {
	r := prng.New(seed)
	b := make([]byte, 0, n+8)
	for len(b) < n {
		b = binary.LittleEndian.AppendUint64(b, r.Uint64())
	}
	return b[:n]
}

// uploadBodies monta corpos de exatamente n bytes: binário cru em três tipos e um multipart com um arquivo binário
// e um campo de texto, como o envio de arquivo de um formulário.
func uploadBodies(seed uint64, n int) map[string]struct {
	ct   string
	body []byte
} {
	head := "--b0und4ry\r\nContent-Disposition: form-data; name=\"uploaded\"; filename=\"foto.png\"\r\nContent-Type: image/png\r\n\r\n"
	tail := "\r\n--b0und4ry\r\nContent-Disposition: form-data; name=\"Upload\"\r\n\r\nEnviar\r\n--b0und4ry--\r\n"
	var mp bytes.Buffer
	mp.WriteString(head)
	mp.Write(randomBytes(seed, n-len(head)-len(tail)))
	mp.WriteString(tail)
	type b = struct {
		ct   string
		body []byte
	}
	return map[string]b{
		"multipart com arquivo binário": {"multipart/form-data; boundary=b0und4ry", mp.Bytes()},
		"image/png":                     {"image/png", randomBytes(seed+1, n)},
		"application/octet-stream":      {"application/octet-stream", randomBytes(seed+2, n)},
		"tipo desconhecido":             {"application/x-foto", randomBytes(seed+3, n)},
	}
}

// Fronteira do corpo documentado (64 KiB): binário aleatório e multipart de 32 KiB, 64 KiB-1 e 64 KiB passam em todos
// os modos, sem request.TOO_LARGE_TO_INSPECT. Antes, o binário acima de ~32 KiB estourava o saldo de passos: cada
// decodificação de texto (UTF-16, %, escape JSON, UTF-7) que mudava um byte gerava uma cópia inteira do corpo.
func TestBinaryUploadUpToBodyLimitPassesInEveryMode(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		for seed, n := range map[uint64]int{1: 32 << 10, 2: bodyLimit - 1, 3: bodyLimit} {
			for name, c := range uploadBodies(seed*10, n) {
				if len(c.body) != n {
					t.Fatalf("%s: corpo de %d bytes, esperava %d", name, len(c.body), n)
				}
				d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/up"), c.ct, c.body))
				if !d.Forward || strings.HasPrefix(d.Reason, "request.") {
					t.Errorf("%s, %s, %d bytes: %s %d %q; corpo dentro do limite tem de passar", mode, name, n, d.Kind, d.Status, d.Reason)
				}
			}
		}
	}
}

// 64 KiB+1: a borda recusa com 413 antes do gate (content-length acima do limite) ou entrega os primeiros 64 KiB
// marcados como parciais, e o adaptador diz que não viu o corpo inteiro. O gate nunca responde
// TOO_LARGE_TO_INSPECT por isso; quando recusa por não ter visto o corpo, a resposta é a mesma da borda: 413.
func TestBinaryUploadAboveBodyLimitIsRefusedAs413(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		for name, c := range uploadBodies(7, bodyLimit+1) {
			r := withBody(f.base(mode, "POST", "/v1/files/up"), c.ct, c.body[:bodyLimit])
			r.Headers["content-length"] = []string{strconv.Itoa(bodyLimit + 1)}
			r.BodySeen = false
			d := f.g.Check(r)
			if d.Reason == "request.TOO_LARGE_TO_INSPECT" {
				t.Errorf("%s, %s: %q; o corte da borda não é orçamento estourado", mode, name, d.Reason)
			}
			if !d.Forward && d.Reason == "request.BODY_NOT_INSPECTED" && d.Status != 413 {
				t.Errorf("%s, %s: %d %q; corpo acima do limite é 413, como na borda", mode, name, d.Status, d.Reason)
			}
		}
	}
}

// ST-1095, BK-L7-15: o custo de varrer binário cresce linear com o tamanho e cabe com folga no saldo do pedido: 64 KiB de binário
// aleatório gasta no máximo 16 passos e 2 bytes de trabalho por byte (texto comum de 256 KB gasta 5,3 passos por byte).
func TestBinaryBodyCostIsLinear(t *testing.T) {
	cost := func(n int) (steps, work int) {
		sc := newScanner(newWorkBudget())
		sc.text(string(randomBytes(11, n)), 0)
		if sc.tooLarge {
			t.Fatalf("%d bytes de binário estouraram o saldo", n)
		}
		return sc.steps, sc.spent()
	}
	s32, _ := cost(32 << 10)
	s64, w64 := cost(bodyLimit)
	t.Logf("binário: 32 KiB %d passos, 64 KiB %d passos e %d bytes de trabalho", s32, s64, w64)
	if s64 > 16*bodyLimit || w64 > 2*bodyLimit {
		t.Errorf("64 KiB de binário: %d passos e %d de trabalho; esperava no máximo %d e %d", s64, w64, 16*bodyLimit, 2*bodyLimit)
	}
	if float64(s64) > 2.3*float64(s32) {
		t.Errorf("custo não linear: 32 KiB %d passos, 64 KiB %d", s32, s64)
	}
	if 3*s64 > maxRequestSteps {
		t.Errorf("64 KiB de binário usa %d de %d passos: folga menor que 3x", s64, maxRequestSteps)
	}
}

// Um token vinculado escondido dentro do arquivo binário, em qualquer das formas que as decodificações leem (puro,
// percent, escape JSON, UTF-16, UTF-7 e base64), continua achado em todos os modos: as decodificações valem para
// cada trecho de texto, e a forma codificada de um token é toda texto.
func TestTokenInsideBinaryUploadStillFound(t *testing.T) {
	enc := map[string]func(string) string{
		"puro": func(s string) string { return s },
		"percent": func(s string) string {
			var b strings.Builder
			for i := range len(s) {
				fmt.Fprintf(&b, "%%%02X", s[i])
			}
			return b.String()
		},
		"escape JSON": func(s string) string {
			var b strings.Builder
			for i := range len(s) {
				fmt.Fprintf(&b, `\u%04x`, s[i])
			}
			return b.String()
		},
		"UTF-16LE": func(s string) string {
			var b strings.Builder
			for i := range len(s) {
				b.WriteByte(s[i])
				b.WriteByte(0)
			}
			return b.String()
		},
		"base64": func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) },
		"percent de escape JSON": func(s string) string {
			var b strings.Builder
			for i := range len(s) {
				fmt.Fprintf(&b, `%%5Cu%04x`, s[i])
			}
			return b.String()
		},
	}
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		for name, e := range enc {
			hidden := []byte("\xff" + e(victim) + "\xff")
			for kind, ct := range map[string]string{"multipart": "multipart/form-data; boundary=b0und4ry", "image/png": "image/png"} {
				bin := randomBytes(3, bodyLimit-len(hidden)-200)
				body := append(append(bin[:len(bin)/2:len(bin)/2], hidden...), bin[len(bin)/2:]...)
				if kind == "multipart" {
					body = append([]byte("--b0und4ry\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n"), body...)
					body = append(body, "\r\n--b0und4ry--\r\n"...)
				}
				d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/up"), ct, body))
				if d.Forward || d.Reason != "token.OUTSIDE_AUTHORIZATION" {
					t.Errorf("%s, %s em %s: %s %q; o token escondido no binário passou", mode, name, kind, d.Kind, d.Reason)
				}
			}
		}
	}
}

// textRuns: texto puro volta inteiro; num binário só os trechos de texto com ao menos minEncodedToken bytes seguem
// para as decodificações (o menor JWT codificado que importa tem 17 bytes).
func TestTextRunsKeepsRunsFromMinEncodedToken(t *testing.T) {
	if got := textRuns("abc"); len(got) != 1 || got[0] != "abc" {
		t.Fatalf("texto puro curto: %q", got)
	}
	long, short := strings.Repeat("a", minEncodedToken), strings.Repeat("b", minEncodedToken-1)
	got := textRuns("\xff" + long + "\x01" + short + "\xfe" + "e30.eyJjbmYiOjF9." + "\x80")
	if len(got) != 2 || got[0] != long || got[1] != "e30.eyJjbmYiOjF9." {
		t.Fatalf("trechos de um binário: %q", got)
	}
}
