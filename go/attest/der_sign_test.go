// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import "testing"

// O primeiro byte do INTEGER carrega o sinal: a leitura sem conversão para int8 precisa dar o mesmo resultado.
func TestDERIntegerSign(t *testing.T) {
	cases := []struct {
		in   []byte
		want int64
	}{
		{[]byte{0x00}, 0},
		{[]byte{0x7f}, 127},
		{[]byte{0x80}, -128},
		{[]byte{0xff}, -1},
		{[]byte{0x00, 0x80}, 128},
		{[]byte{0x80, 0x00}, -32768},
		{[]byte{0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 1<<63 - 1},
		{[]byte{0x80, 0, 0, 0, 0, 0, 0, 0}, -1 << 63},
	}
	for _, c := range cases {
		got, err := derElement{content: c.in}.integer()
		if err != nil || got != c.want {
			t.Fatalf("% x: got %d, %v; want %d", c.in, got, err, c.want)
		}
	}
}

// Comprimento de texto maior que os bytes restantes é recusado antes de qualquer fatia.
func TestCBORLengthBeyondInput(t *testing.T) {
	for _, in := range [][]byte{
		{0x62, 'a'},                    // texto de 2 com 1 byte
		{0x5b, 0, 0, 0, 1, 0, 0, 0, 0}, // bytes de 2^32
		{0x9b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, // array de 2^63-1
		{0xa1, 0x01}, // mapa de 1 sem valor
	} {
		r := &cborReader{b: in}
		if _, err := r.item(0); err == nil {
			t.Fatalf("% x aceito", in)
		}
	}
}
