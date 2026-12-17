// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"testing"
)

// Bordas da leitura tolerante que os casos de stray_lenient_test.go não separam: cada caso abaixo depende de um só
// ramo de stray.go (alinhamento, corte no "=", alfabetos misturados, percent-encoding antes de pular caracteres,
// ";" entre cookies), e tem de ser recusado em todo modo.
func TestPackedTokenEdgesEachNeedTheirBranch(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		pack := base64.RawStdEncoding.EncodeToString([]byte(`{"t":"` + victim + `"}`))
		// 0xfb 0xef 0xbe vira "++++" no alfabeto padrão e "----" no URL: os dois primeiros trocados misturam os alfabetos
		mixed := "--" + base64.RawStdEncoding.EncodeToString(append([]byte{0xfb, 0xef, 0xbe}, `{"t":"`+victim+`"}`...))[2:]
		hdr := func(k, v string) *CheckRequest {
			r := f.base(mode, "GET", "/v1/files/a")
			r.Headers[k] = []string{v}
			return r
		}
		cases := map[string]*CheckRequest{
			"um caractere base64 colado antes":       hdr("x-state", "q"+pack),
			"dois caracteres base64 colados antes":   hdr("x-state", "qq"+pack),
			"três caracteres base64 colados antes":   hdr("x-state", "qqq"+pack),
			"nome com = antes, num cabeçalho comum":  hdr("x-state", "sessid="+pack),
			"alfabetos padrão e URL misturados":      hdr("x-state", mixed),
			"caractere estranho em percent-encoding": hdr("cookie", "s="+breakEvery(pack, 16, "%21")),
			"cookies separados por ; sem espaço":     hdr("cookie", "zz=ab;s="+breakEvery(pack, 16, "!")),
		}
		for name, r := range cases {
			if d := f.g.Check(r); d.Forward {
				t.Errorf("%s: %s: token vinculado passou (%s %q)", mode, name, d.Kind, d.Reason)
			}
		}
	}
}
