// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"strings"
	"testing"
)

// O 429 do desafio do gate (ext_authz negado, flag UAEX) leva a página e os cabeçalhos do desafio. O mapeador de
// resposta local trocava todo 429 por {"error":"rate_limited"}, e o navegador nunca recebia o desafio (achado no
// ensaio amd64). Só o 429 do balde de tokens (flag RL) vira o JSON de limite de taxa.
func TestRateLimitedBodyOnlyForTokenBucket(t *testing.T) {
	blocks, err := Render(Reference(Normal), Reference(Paranoia))
	if err != nil {
		t.Fatal(err)
	}
	hcm := blocks["hcm"]
	var mapper []string
	in := false
	for _, l := range strings.Split(hcm, "\n") {
		s := strings.TrimSpace(l)
		if strings.HasPrefix(s, "- filter:") {
			if in {
				break
			}
			in = strings.Contains(s, "default_value: 429")
		}
		if in {
			mapper = append(mapper, s)
		}
	}
	if len(mapper) == 0 {
		t.Fatalf("mapeador do 429 ausente:\n%s", hcm)
	}
	m := strings.Join(mapper, "\n")
	if !strings.Contains(mapper[0], "and_filter") || !strings.Contains(mapper[0], "response_flag_filter: { flags: [ RL ] }") {
		t.Fatalf("o mapeador do 429 precisa casar só a flag RL (balde de tokens), não todo 429:\n%s", m)
	}
	if !strings.Contains(m, `'{"error":"rate_limited"}'`) {
		t.Fatalf("o 429 do balde perdeu o corpo JSON:\n%s", m)
	}
	if strings.Count(hcm, "rate_limited") != 1 {
		t.Fatalf("o corpo rate_limited só pode existir no mapeador do balde:\n%s", hcm)
	}
}
