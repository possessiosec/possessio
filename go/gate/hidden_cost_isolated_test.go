// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build isolated

package gate

// Testes de custo medidos em trabalho: os bytes que a varredura do gate trata (texto recebido mais o decodificado
// e testado), nas mesmas contas dos tetos maxScan e maxRequestWork. O número não depende da máquina nem da carga; em
// tempo de parede o mesmo pedido ia de 5 ms (máquina parada) a 11–19 ms (lane paralela), e era a carga, não o
// gate, que decidia. Com a build tag isolated eles rodam fora da rodada paralela da lane go, sozinhos em seguida: go test -tags isolated -p 1 -count=1 -run '^(...)$'. A lane conta os testes que
// passaram contra os declarados aqui: teste que não rodou reprova.

import (
	"encoding/base64"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// stepsCeil é o teto de passos de varredura por pedido: o saldo maxRequestSteps mais a folga de um texto, porque a
// conta fecha no começo de cada texto (o mesmo limite de TestRequestStepsAreBounded). Os passos acompanham a CPU (no
// Mac, cerca de 1,9 ns por passo; a medida na VM da CI está pendente) e, diferente dos bytes, não ficam baratos para
// a forma que gasta muita CPU em poucos bytes.
const stepsCeil = maxRequestSteps + 16*maxScan

// requestCost é o que o Check gasta varrendo o pedido no saldo dado: caminho e cabeçalhos, e o corpo quando há, do
// mesmo saldo, como no Check. Devolve os passos e os bytes de varredura.
func requestCost(r *CheckRequest, w *workBudget) (steps, work int) {
	st := strayTokensIn(r.RawPath, r.Headers, w)
	steps, work = st.steps, st.work
	if len(r.Body) > 0 {
		bd, _ := strayBodyIn(r.Body, r.Headers, w)
		steps, work = steps+bd.steps, work+bd.work
	}
	return steps, work
}

// costlyUnauthenticated é o pedido sem credencial mais caro de varrer: 30 KiB de cabeçalho e 64 KiB de corpo
// com base64, escapes \u e %XX em toda parte.
func costlyUnauthenticated() *CheckRequest {
	var hb, bb strings.Builder
	for i := 0; hb.Len() < 30_000; i++ {
		fmt.Fprintf(&hb, "%sa.%s.%%%02x,", strconv.Itoa(i), base64.RawURLEncoding.EncodeToString([]byte(`{"x":"`+strconv.Itoa(i)+`A"}`)), i%256)
	}
	for i := 0; bb.Len() < 65_000; i++ {
		fmt.Fprintf(&bb, "%sa.%s.\\u0041%%41 ", strconv.Itoa(i), base64.RawURLEncoding.EncodeToString([]byte(`{"y":"`+strconv.Itoa(i)+`B"}`)))
	}
	r := withBody(bare("POST", "/v1/files/up"), "application/json", []byte(bb.String()))
	r.Headers["x-junk"] = []string{hb.String()}
	return r
}

// R4-11 (DoS de CPU). Antes do ramo, um pedido sem credencial custava microssegundos. Agora todo pedido, antes de
// qualquer checagem, passa pela leitura tolerante; o saldo de passos do pedido segura a CPU que ela gasta.
func TestHiddenMoreScanCPUCostUnauthenticated(t *testing.T) {
	f := r4(t, "enforce", false)
	r := costlyUnauthenticated()
	// Recusa sem credencial, ou antes pelo saldo de passos, que corta este pedido montado antes do fim: nos dois casos
	// ninguém passa, e o custo medido abaixo é o que o gate gastou até recusar.
	d := f.g.Check(r)
	if d.Kind != "deny" || d.Reason != "proof.MISSING" && d.Reason != "request.TOO_LARGE_TO_INSPECT" {
		t.Fatalf("o pedido caro não é o sem credencial: %s %q", d.Kind, d.Reason)
	}
	received := len(r.Body) + len(r.Headers["x-junk"][0])
	steps, work := requestCost(r, newWorkBudget())
	free, _ := requestCost(r, unbounded())
	t.Logf("30 KiB cabeçalho + 64 KiB corpo: %d passos (%.1f por byte recebido; sem saldo %d), %d bytes de varredura; teto %d passos", steps, float64(steps)/float64(received), free, work, stepsCeil)
	if steps < received {
		t.Fatalf("a varredura contou %d passos para %d bytes recebidos: o trabalho não está sendo medido", steps, received)
	}
	if steps > stepsCeil {
		t.Errorf("pedido sem credencial custa %d passos de varredura no gate; teto %d (timeout do ext_authz é 250 ms)", steps, stepsCeil)
	}
}

// A medição pega regressão: o mesmo pedido varrido mais uma vez por camada (o que uma decodificação a mais faz)
// custa mais passos, e sem o saldo do pedido passa do teto.
func TestHiddenMoreScanCPUCostDetectsRegression(t *testing.T) {
	r := costlyUnauthenticated()
	once, _ := requestCost(r, unbounded())
	// regressão simulada: o corpo e o cabeçalho caros entram de novo, em base64 (uma camada a mais para decodificar)
	r.Headers["x-junk-2"] = []string{base64.StdEncoding.EncodeToString([]byte(r.Headers["x-junk"][0]))}
	r.Headers["x-junk-3"] = []string{base64.StdEncoding.EncodeToString(r.Body)}
	r.Headers["x-junk-4"] = []string{base64.RawURLEncoding.EncodeToString(r.Body)}
	twice, _ := requestCost(r, unbounded())
	t.Logf("uma vez: %d passos; com a camada a mais: %d passos; teto %d", once, twice, stepsCeil)
	if twice <= once {
		t.Fatalf("a camada a mais não custou nada (%d <= %d): a medição não vê decodificação", twice, once)
	}
	if twice <= stepsCeil {
		t.Errorf("custo de %d passos com a camada a mais ficou abaixo do teto de %d: a medição não pega regressão", twice, stepsCeil)
	}
}

// scaleShapes são formas de pedido lineares por construção, no tamanho n: cada uma passa por uma camada da leitura
// tolerante (percent, escapes JSON, UTF-7, base64 em texto, formulário, JSON, aninhado, JWT sem cnf). A busca de
// começos de JWT ("ey" antes de um ponto) é quadrática de propósito e fica fora: paga do orçamento de trabalho.
func scaleShapes(n int) map[string]*CheckRequest {
	fill := func(unit string) string { return strings.Repeat(unit, max(1, n/len(unit))) }
	b64 := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	jwt := "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"x","iat":1}`)) + ".c2ln "
	nested := b64(b64(b64(b64(`{"k":"`+strings.Repeat("v", 60)+`"}`)))) + " "
	shapes := map[string]string{
		"percent":         fill("a%41b%2Ec%zz "),
		"escapes JSON":    fill(`"a\u0041\/b\\c" `),
		"UTF-7":           fill("x+AC4-y+AEEAQgBD- "),
		"base64 de texto": fill(b64("texto comum sem token nenhum aqui ") + " "),
		"formulário":      fill("a=" + strings.Repeat("QUJD", 16) + "&"),
		"JSON de base64":  fill(`"` + strings.Repeat("QUJD", 16) + `",`),
		"base64 aninhado": fill(nested),
		"JWT sem cnf":     fill(jwt),
		"pedido caro":     fill(fmt.Sprintf("7a.%s.%%07,", base64.RawURLEncoding.EncodeToString([]byte(`{"x":"7A"}`))) + "1a.eyJ5IjoiMUIifQ.\\u0041%41 "),
	}
	out := map[string]*CheckRequest{}
	for name, v := range shapes {
		r := withBody(bare("POST", "/v1/files/up"), "application/json", []byte(v))
		r.Headers["x-junk"] = []string{v}
		out[name] = r
	}
	return out
}

// scanCost devolve os passos da varredura e os bytes que ela alocou (o menor de três: nada mais roda no processo).
func scanCost(r *CheckRequest) (steps int, alloc uint64, reason string) {
	alloc = ^uint64(0)
	for range 3 {
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		st := strayTokens(r.RawPath, r.Headers)
		bd, _ := strayBody(r.Body, r.Headers)
		runtime.ReadMemStats(&b)
		steps, reason = st.steps+bd.steps, st.reason+bd.reason
		alloc = min(alloc, b.TotalAlloc-a.TotalAlloc)
	}
	return steps, alloc, reason
}

// A regressão por byte (um laço quadrático numa camada) volta a ser pega sem relógio: a mesma forma com 4 vezes o
// tamanho custa no máximo 4,5 vezes os passos e 4,5 vezes a memória alocada. Os passos pegam o laço que conta; a
// alocação pega a cópia quadrática (concatenar texto num laço), que não passa por laço nenhum da varredura.
func TestHiddenMoreScanCPUCostScalesLinearly(t *testing.T) {
	const n = 16 << 10
	small, large := scaleShapes(n), scaleShapes(4*n)
	for name := range small {
		s1, a1, why1 := scanCost(small[name])
		s4, a4, why4 := scanCost(large[name])
		t.Logf("%s: passos %d → %d (%.2fx); alocado %d → %d (%.2fx)", name, s1, s4, float64(s4)/float64(s1), a1, a4, float64(a4)/float64(a1))
		if why1 != "" || why4 != "" {
			t.Fatalf("%s: a forma foi recusada (%q, %q): a escala não é medida", name, why1, why4)
		}
		if s1 < n {
			t.Errorf("%s: %d passos para %d bytes: a varredura não está contando", name, s1, n)
		}
		if float64(s4) > 4.5*float64(s1) {
			t.Errorf("%s: 4x o tamanho custa %.2fx os passos (teto 4,5x): laço que não cresce linear", name, float64(s4)/float64(s1))
		}
		if float64(a4) > 4.5*float64(a1) {
			t.Errorf("%s: 4x o tamanho aloca %.2fx (teto 4,5x): cópia que não cresce linear", name, float64(a4)/float64(a1))
		}
	}
}
