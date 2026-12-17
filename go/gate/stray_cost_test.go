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
// tamanho dele (bem abaixo de maxWork, 32 vezes o maior corpo), e nenhum vira recusa por orçamento. Um anexo binário
// não passa da decodificação (hasText).
func TestTolerantReadingWorkCeiling(t *testing.T) {
	for name, b := range costBodies() {
		sc := newScanner()
		sc.text(b, 0)
		sc.packedBody(b)
		if used := maxWork - sc.work; used > 2*len(b) || sc.tooLarge {
			t.Errorf("%s: %d bytes de trabalho para %d de corpo (recusa por orçamento: %v)", name, used, len(b), sc.tooLarge)
		}
	}
	bin := costBodies()["anexo binário em base64 num JSON"]
	sc := newScanner()
	sc.packedBody(bin)
	if used := maxWork - sc.work; used > len(bin)/8 {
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
