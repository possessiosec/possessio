// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"strings"
	"testing"
)

// costBodies são corpos legítimos de 62 a 256 KB, sem credencial, que mais exercitam a leitura tolerante: base64
// de binário (anexo), de texto, cortado em "=", em formulário e em muitos textos JSON.
func costBodies() map[string]string {
	bin := make([]byte, 46<<10)
	// byte(i*131 + i>>7) sem conversão: a soma em uint8 dá a volta como o byte.
	var a, b uint8
	for i := range bin {
		bin[i] = a + b
		a += 131
		if i&127 == 127 {
			b++
		}
	}
	return map[string]string{
		"anexo binário em base64 num JSON": `{"f":"` + base64.StdEncoding.EncodeToString(bin) + `"}`,
		"base64 de texto cortado em =":     strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=", (256<<10)/36),
		"formulário de valores base64":     strings.Repeat("a="+strings.Repeat("QUJD", 16)+"&", (256<<10)/68),
		"muitos textos base64 num JSON":    strings.Repeat(`"`+strings.Repeat("QUJD", 16)+`",`, (256<<10)/67),
		"um base64 de texto de 256 KB":     base64.StdEncoding.EncodeToString([]byte(strings.Repeat("texto comum sem token ", (190<<10)/22))),
		"texto comum de 256 KB":            strings.Repeat("lorem ipsum dolor sit amet ", (256<<10)/27),
	}
}

// Teto de custo da leitura tolerante: o trabalho de decodificação de um corpo legítimo cresce no máximo duas vezes o
// tamanho dele (abaixo de maxRequestWork, o saldo do pedido), e nenhum vira recusa por orçamento. Um anexo binário
// não passa da decodificação (looseText).
func TestTolerantReadingWorkCeiling(t *testing.T) {
	for name, b := range costBodies() {
		sc := newScanner(newWorkBudget())
		sc.text(b, 0)
		if used := sc.used - sc.recv; used > 2*len(b) || sc.tooLarge { // só o decodificado e testado
			t.Errorf("%s: %d bytes de trabalho para %d de corpo (recusa por orçamento: %v)", name, used, len(b), sc.tooLarge)
		}
	}
	bin := costBodies()["anexo binário em base64 num JSON"]
	sc := newScanner(newWorkBudget())
	sc.loose(bin, 1)
	if used := sc.used; used > len(bin)/8 {
		t.Errorf("anexo binário: %d bytes de trabalho na leitura tolerante, o binário foi lido como texto", used)
	}
}

func BenchmarkStrayBodyLegitimateWorstCases(b *testing.B) {
	h := map[string][]string{"content-type": {"application/json"}}
	for name, body := range costBodies() {
		bb := []byte(body)
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				strayBody(bb, h)
			}
		})
	}
}

// Cada decodificador conta ao menos um passo por byte que lê: um laço que deixa de contar some do teste de escala
// (a contagem cai linear), e é aqui que aparece.
func TestDecodersCountTheirSteps(t *testing.T) {
	inputs := map[string]string{
		"percent": strings.Repeat("a%41b%zz", 512),
		"JSON":    strings.Repeat(`aA\/b\\`, 512),
		"UTF-7":   strings.Repeat("texto comum fora do segmento +AC4- ", 128), // quase tudo fora de "+…-": cada byte conta
		"base64":  base64.StdEncoding.EncodeToString([]byte(strings.Repeat("texto comum sem token ", 128))),
	}
	for name, in := range inputs {
		var n int
		switch name {
		case "percent":
			lenientUnescapeN(in, &n)
		case "JSON":
			jsonUnescapeN(in, &n)
		case "UTF-7":
			utf7DecodeN(in, &n)
		case "base64":
			sc := newScanner(newWorkBudget())
			if sc.loose(in, maxDecodeDepth); sc.used == 0 {
				t.Fatal("base64 de texto não decodificou")
			}
			n = sc.steps
		}
		if n < len(in) {
			t.Errorf("%s: %d passos para %d bytes lidos: o laço não está contando", name, n, len(in))
		}
	}
}
