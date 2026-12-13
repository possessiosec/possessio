// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"errors"
	"math"
	"unicode/utf8"
)

// CBOR (RFC 8949) estrito para objetos de atestação (ST-214): inteiros, bytes, texto UTF-8, arrays e mapas, todos
// com tamanho definido. Recusa tamanho indefinido, tags, floats, simples, chaves repetidas, bytes sobrando e
// aninhamento além de 16. Valores: int64, []byte, string, []any e map[any]any; chave de mapa do tipo bytes vira
// bytesKey (comparável pelo conteúdo).

const cborMaxDepth = 16

type bytesKey string

var errCBOR = errors.New("CBOR fora do perfil")

type cborReader struct {
	b []byte
	i int
}

// cborDecode lê exatamente um item, sem bytes sobrando.
func cborDecode(data []byte) (v any, err error) {
	c := &cborReader{b: data}
	v, err = c.item(0)
	if err != nil {
		return nil, err
	}
	if c.i != len(data) {
		return nil, errCBOR
	}
	return v, nil
}

// cborFirstLength é o tamanho em bytes do primeiro item; o resto não é lido.
func cborFirstLength(data []byte) (int, error) {
	c := &cborReader{b: data}
	if _, err := c.item(0); err != nil {
		return 0, err
	}
	return c.i, nil
}

func (c *cborReader) u8() (byte, error) {
	if c.i >= len(c.b) {
		return 0, errCBOR
	}
	v := c.b[c.i]
	c.i++
	return v, nil
}

func (c *cborReader) argument(info byte) (uint64, error) {
	if info < 24 {
		return uint64(info), nil
	}
	var n int
	switch info {
	case 24:
		n = 1
	case 25:
		n = 2
	case 26:
		n = 4
	case 27:
		n = 8
	default:
		return 0, errCBOR // tamanho indefinido ou reservado
	}
	var v uint64
	for k := 0; k < n; k++ {
		b, err := c.u8()
		if err != nil {
			return 0, err
		}
		v = v<<8 | uint64(b)
	}
	if v > 1<<63-1 {
		return 0, errCBOR // inteiro grande demais
	}
	return v, nil
}

// length converte o argumento em quantidade de itens de `unit` bytes no mínimo e recusa o que não cabe nos bytes
// restantes.
func (c *cborReader) length(arg uint64, unit int) (int, error) {
	if arg > math.MaxInt32 {
		return 0, errCBOR
	}
	n := int(arg)
	if n > (len(c.b)-c.i)/unit {
		return 0, errCBOR
	}
	return n, nil
}

func (c *cborReader) item(depth int) (any, error) {
	if depth > cborMaxDepth {
		return nil, errCBOR
	}
	head, err := c.u8()
	if err != nil {
		return nil, err
	}
	major, info := head>>5, head&0x1f
	arg, err := c.argument(info)
	if err != nil {
		return nil, err
	}
	switch major {
	case 0, 1:
		if arg > math.MaxInt64 {
			return nil, errCBOR
		}
		if major == 0 {
			return int64(arg), nil
		}
		return -1 - int64(arg), nil
	case 2, 3:
		n, err := c.length(arg, 1)
		if err != nil {
			return nil, err
		}
		raw := c.b[c.i : c.i+n]
		c.i += n
		if major == 3 {
			if !utf8.Valid(raw) {
				return nil, errCBOR
			}
			return string(raw), nil
		}
		return append([]byte(nil), raw...), nil
	case 4:
		n, err := c.length(arg, 1)
		if err != nil {
			return nil, err
		}
		out := make([]any, 0, n)
		for k := 0; k < n; k++ {
			v, err := c.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		n, err := c.length(arg, 2)
		if err != nil {
			return nil, err
		}
		out := make(map[any]any, n)
		for k := 0; k < n; k++ {
			key, err := c.item(depth + 1)
			if err != nil {
				return nil, err
			}
			switch t := key.(type) {
			case []byte:
				key = bytesKey(t)
			case int64, string:
			default:
				return nil, errCBOR // chave de mapa inválida
			}
			if _, dup := out[key]; dup {
				return nil, errCBOR
			}
			v, err := c.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out[key] = v
		}
		return out, nil
	}
	return nil, errCBOR // tags, floats e simples fora do perfil
}
