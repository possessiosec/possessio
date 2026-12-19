// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"slices"
	"strings"
	"testing"
)

// Corpo comprimido com o nome do campo só no descomprimido. Com um corpo curto o gzip guarda o texto como veio (bloco
// sem compressão) e o nome aparece nos bytes crus: um teste assim passa pela varredura do cru e não vê se o gate lê o
// descomprimido. Aqui o enchimento repetido faz o compressor trocar o texto por códigos, e cada caso confere que o
// nome não está nos bytes que chegam.

// compressedForms devolve o texto em cada codificação que o gate abre: gzip, deflate como zlib (RFC 9110) e deflate
// cru (o que alguns clientes mandam). A chave é o nome do caso; enc, o Content-Encoding.
func compressedForms(t *testing.T, plain string) []struct {
	name, enc string
	body      []byte
} {
	t.Helper()
	write := func(w io.WriteCloser) {
		if _, err := w.Write([]byte(plain)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var g, z, f bytes.Buffer
	write(gzip.NewWriter(&g))
	write(zlib.NewWriter(&z))
	fw, err := flate.NewWriter(&f, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	write(fw)
	return []struct {
		name, enc string
		body      []byte
	}{{"gzip", "gzip", g.Bytes()}, {"deflate zlib", "deflate", z.Bytes()}, {"deflate cru", "deflate", f.Bytes()}}
}

// hiddenIn falha o teste se algum dos nomes aparece nos bytes crus: o caso não provaria nada.
func hiddenIn(t *testing.T, raw []byte, names ...string) {
	t.Helper()
	for _, n := range names {
		if bytes.Contains(bytes.ToLower(raw), []byte(n)) {
			t.Fatalf("o nome %q aparece nos bytes comprimidos; o caso passaria pela varredura do cru", n)
		}
	}
}

var compressedPad = strings.Repeat("campo=valor&", 64)

func TestCompressedBodyAccessTokenNameInEveryEncoding(t *testing.T) {
	mp := strings.Repeat("--b\r\nContent-Disposition: form-data; name=\"campo\"\r\n\r\nvalor\r\n", 16)
	for _, c := range []struct{ name, ct, plain, control string }{
		{"formulário", "application/x-www-form-urlencoded", compressedPad + "access_token=opaco", compressedPad + "access_tokem=opaco"},
		{"JSON", "application/json", `{"a":"` + compressedPad + `","access_token":"opaco"}`, `{"a":"` + compressedPad + `","access_tokem":"opaco"}`},
		{"multipart", "multipart/form-data; boundary=b",
			mp + "--b\r\nContent-Disposition: form-data; name=\"access_token\"\r\n\r\nopaco\r\n--b--\r\n",
			mp + "--b\r\nContent-Disposition: form-data; name=\"access_tokem\"\r\n\r\nopaco\r\n--b--\r\n"},
	} {
		for i, f := range compressedForms(t, c.plain) {
			hiddenIn(t, f.body, "access_token")
			h := map[string][]string{"content-type": {c.ct}, "content-encoding": {f.enc}}
			if st, unknown := strayBody(f.body, h); st.reason != "token.QUERY" || unknown {
				t.Errorf("%s %s: access_token só no descomprimido: motivo %q, não inspecionado %v; quero token.QUERY", c.name, f.name, st.reason, unknown)
			}
			ctl := compressedForms(t, c.control)[i]
			if st, unknown := strayBody(ctl.body, h); st.reason != "" || unknown {
				t.Errorf("%s %s controle (access_tokem): motivo %q, não inspecionado %v", c.name, f.name, st.reason, unknown)
			}
		}
	}
}

func TestCompressedBodyMethodOverrideInEveryEncoding(t *testing.T) {
	for _, c := range []struct{ name, ct, plain string }{
		{"formulário", "application/x-www-form-urlencoded", compressedPad + "_method=DELETE"},
		{"JSON", "application/json", `{"a":"` + compressedPad + `","_method":"DELETE"}`},
	} {
		for _, f := range compressedForms(t, c.plain) {
			hiddenIn(t, f.body, "_method", "delete")
			req := withBody(bare("POST", "/v1/items/7"), c.ct, f.body, "content-encoding", f.enc)
			if got, ambiguous := methodOverrides(req); !slices.Contains(got, "DELETE") || ambiguous {
				t.Errorf("%s %s: _method só no descomprimido: %q ambíguo=%v; quero DELETE", c.name, f.name, got, ambiguous)
			}
		}
	}
}

// O mesmo pelo Check: em enforce, com credencial válida, o access_token no formulário comprimido é recusado com o
// motivo de sempre; sem ele, o mesmo corpo comprimido passa.
func TestCompressedBodyAccessTokenRefusedByCheck(t *testing.T) {
	for _, f := range compressedForms(t, compressedPad+"access_token=opaco") {
		hiddenIn(t, f.body, "access_token")
		g := r4(t, "enforce", false)
		d := g.g.Check(withBody(g.own("POST", "/v1/files/upload"), "application/x-www-form-urlencoded", f.body, "content-encoding", f.enc))
		if d.Forward || d.Reason != "token.QUERY" {
			t.Errorf("%s: access_token no formulário comprimido: passou=%v motivo %q; quero recusa token.QUERY", f.name, d.Forward, d.Reason)
		}
	}
	for _, f := range compressedForms(t, compressedPad+"outro=opaco") {
		g := r4(t, "enforce", false)
		if d := g.g.Check(withBody(g.own("POST", "/v1/files/upload"), "application/x-www-form-urlencoded", f.body, "content-encoding", f.enc)); !d.Forward {
			t.Errorf("%s controle: formulário comprimido sem access_token recusado: %q", f.name, d.Reason)
		}
	}
}
