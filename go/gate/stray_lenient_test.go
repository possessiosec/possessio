// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

// Achados ao escrever os testes das mudanças semeadas que nenhum teste via: cada variante abaixo é lida por um backend
// comum como o token vinculado da vítima, e tem de ser recusada em todo modo, como a forma plana.

func utf7Whole(s string) string {
	var raw []byte
	for _, u := range utf16.Encode([]rune(s)) {
		raw = binary.BigEndian.AppendUint16(raw, u)
	}
	return "+" + base64.RawStdEncoding.EncodeToString(raw)
}

func TestPackedBoundTokenIsFoundAsLenientBackendsReadIt(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		pack := base64.StdEncoding.EncodeToString([]byte(`{"t":"` + victim + `"}`))
		for pad := " "; strings.HasSuffix(pack, "="); pad += " " { // sem "=", para o caractere a mais sobrar de fato
			pack = base64.StdEncoding.EncodeToString([]byte(`{"t":"` + victim + `"` + pad + `}`))
		}
		basic := base64.StdEncoding.EncodeToString([]byte("user:" + victim))
		hdr := func(k, v string) *CheckRequest {
			r := f.base(mode, "GET", "/v1/files/a")
			r.Headers[k] = []string{v}
			return r
		}
		cases := map[string]*CheckRequest{
			"controle: base64 no cookie": hdr("cookie", "s="+pack),
			"UTF-7 sem o traço final, que a RFC 2152 permite antes de aspas": withBody(f.base(mode, "POST", "/v1/files/a"),
				"application/json; charset=utf-7", []byte(`{"t":"`+utf7Whole(victim)+`"}`)),
			"nome de cookie com muitos separadores, depois de outro cookie": hdr("cookie", "z=abc; __Host-my_app_session_id_token_v2_x="+pack),
			"um caractere a mais no fim, que Node e PHP ignoram":            hdr("x-state", pack+"A"),
			"um ponto no meio, que Node e PHP pulam":                        hdr("x-state", pack[:40]+"."+pack[40:]),
			"caracteres estranhos a cada 16, que Node e PHP pulam":          hdr("cookie", "s="+breakEvery(pack, 16, "!")),
		}
		cases["traço a cada 16, que o PHP pula"] = hdr("cookie", "s="+breakEvery(pack, 16, "-"))
		cases["ponto no meio num valor da query"] = f.base(mode, "GET", "/v1/files/a?s="+breakEvery(pack, 16, "."))
		cases["ponto no meio num campo do formulário"] = withBody(f.base(mode, "POST", "/v1/files/a"),
			"application/x-www-form-urlencoded", []byte("s="+breakEvery(pack, 16, ".")))
		cases["ponto no meio num texto do JSON"] = withBody(f.base(mode, "POST", "/v1/files/a"),
			"application/json", []byte(`{"s":"`+breakEvery(pack, 16, ".")+`"}`))
		cases["o mesmo JSON comprimido"] = withBody(f.base(mode, "POST", "/v1/files/a"),
			"application/json", gz(`{"s":"`+breakEvery(pack, 16, ".")+`"}`), "content-encoding", "gzip")
		if mode != "enforce" { // em enforce o Authorization já é o da própria prova
			b := bare("GET", "/v1/files/a")
			b.Headers["authorization"] = []string{"Basic " + basic}
			cases["controle: senha do Basic"] = b
			p := bare("GET", "/v1/files/a")
			p.Headers["authorization"] = []string{"Basic " + breakEvery(strings.TrimRight(basic, "="), 16, "~")}
			cases["Basic com ~ no meio, que o PHP pula"] = p
		}
		for name, r := range cases {
			if d := f.g.Check(r); d.Forward {
				t.Errorf("%s: %s: token vinculado passou (%s %q)", mode, name, d.Kind, d.Reason)
			}
		}
	}
}

func breakEvery(s string, n int, sep string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += n {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(s[i:min(i+n, len(s))])
	}
	return b.String()
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}
