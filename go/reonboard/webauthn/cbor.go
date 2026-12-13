// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package webauthn

import (
	"encoding/binary"
	"math"
)

// Decodificador CBOR (RFC 8949) mínimo e estrito para o objeto de atestação e a chave COSE: só tamanhos
// definidos, inteiros, bytes, texto UTF-8, listas, mapas sem chave repetida, false/true/null. Floats, tags e
// tamanhos indefinidos são recusados. Profundidade máxima 8 e no máximo 64 itens por lista ou mapa.

const (
	maxCBORDepth = 8
	maxCBORItems = 64
)

// cborValue: int64 (major 0 e 1), []byte, string, []any, cborMap, bool, nil. Argumentos de 8 bytes são
// recusados: nada no objeto de atestação nem na chave COSE precisa deles.
type cborMap struct {
	keys []any
	vals []any
}

func (m cborMap) get(k any) (any, bool) {
	for i, x := range m.keys {
		if keyEqual(x, k) {
			return m.vals[i], true
		}
	}
	return nil, false
}

// intKey normaliza a chave inteira para comparação: uint64 e int64 viram int64 quando cabem.
func keyEqual(a, b any) bool {
	ai, aok := asInt(a)
	bi, bok := asInt(b)
	if aok && bok {
		return ai == bi
	}
	as, aok := a.(string)
	bs, bok := b.(string)
	return aok && bok && as == bs
}

func asInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	}
	return 0, false
}

// decodeCBOR lê um item no começo de b e devolve o item e quantos bytes consumiu.
func decodeCBOR(b []byte, depth int) (any, int, error) {
	if depth > maxCBORDepth || len(b) == 0 {
		return nil, 0, ErrCBOR
	}
	major, info := b[0]>>5, b[0]&0x1f
	n, hl, err := cborArg(b, info)
	if err != nil {
		return nil, 0, err
	}
	switch major {
	case 0:
		return n, hl, nil
	case 1:
		return -1 - n, hl, nil
	case 2, 3:
		end, ok := within(len(b), hl, n)
		if !ok {
			return nil, 0, ErrCBOR
		}
		if major == 2 {
			return append([]byte(nil), b[hl:end]...), end, nil
		}
		s := string(b[hl:end])
		if !validUTF8(s) {
			return nil, 0, ErrCBOR
		}
		return s, end, nil
	case 4, 5:
		if n > maxCBORItems {
			return nil, 0, ErrCBOR
		}
		off := hl
		if major == 4 {
			out := make([]any, 0, n)
			for i := int64(0); i < n; i++ {
				v, c, err := decodeCBOR(b[off:], depth+1)
				if err != nil {
					return nil, 0, err
				}
				out, off = append(out, v), off+c
			}
			return out, off, nil
		}
		m := cborMap{}
		for i := int64(0); i < n; i++ {
			k, c, err := decodeCBOR(b[off:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			off += c
			if _, isInt := asInt(k); !isInt {
				if _, isStr := k.(string); !isStr {
					return nil, 0, ErrCBOR
				}
			}
			if _, dup := m.get(k); dup {
				return nil, 0, ErrCBOR
			}
			v, c, err := decodeCBOR(b[off:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			off += c
			m.keys, m.vals = append(m.keys, k), append(m.vals, v)
		}
		return m, off, nil
	case 7:
		switch info {
		case 20:
			return false, 1, nil
		case 21:
			return true, 1, nil
		case 22:
			return nil, 1, nil
		}
	}
	return nil, 0, ErrCBOR
}

// within devolve hl+n se o item de n bytes cabe no que sobra de b.
func within(total, hl int, n int64) (int, bool) {
	rest := total - hl
	if n < 0 || n > int64(rest) || n > math.MaxInt32 {
		return 0, false
	}
	return hl + int(n), true
}

// cborArg lê o argumento do cabeçalho; recusa tamanho indefinido (31), os valores reservados (28..30) e o
// argumento de 8 bytes (27). A forma mais curta é exigida, para que o mesmo valor não tenha duas codificações.
func cborArg(b []byte, info byte) (int64, int, error) {
	switch {
	case info < 24:
		return int64(info), 1, nil
	case info == 24 && len(b) >= 2:
		if b[1] < 24 {
			return 0, 0, ErrCBOR
		}
		return int64(b[1]), 2, nil
	case info == 25 && len(b) >= 3:
		v := int64(binary.BigEndian.Uint16(b[1:3]))
		if v < 1<<8 {
			return 0, 0, ErrCBOR
		}
		return v, 3, nil
	case info == 26 && len(b) >= 5:
		v := int64(binary.BigEndian.Uint32(b[1:5]))
		if v < 1<<16 {
			return 0, 0, ErrCBOR
		}
		return v, 5, nil
	}
	return 0, 0, ErrCBOR
}

// decodeCBORExact lê exatamente um item, sem bytes sobrando.
func decodeCBORExact(b []byte) (any, error) {
	v, n, err := decodeCBOR(b, 0)
	if err != nil || n != len(b) {
		return nil, ErrCBOR
	}
	return v, nil
}
