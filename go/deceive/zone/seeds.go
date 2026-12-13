// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
)

// rng é o SplitMix64 com o mesmo gamma e a mesma derivação de int, long e double em toda chamada: a mesma semente
// dá a mesma sequência, e os vetores de referência ficam estáveis. Não é gerador criptográfico e não
// precisa ser: só escolhe valores fictícios e variação de tempo.
type rng struct{ seed uint64 }

const goldenGamma = 0x9e3779b97f4a7c15

// seeded deriva a semente de partes textuais (SHA-256 das partes, cada uma seguida de um byte zero).
func seeded(parts ...string) *rng {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return &rng{seed: binary.BigEndian.Uint64(h.Sum(nil)[:8])}
}

func (r *rng) next() uint64 {
	r.seed += goldenGamma
	return r.seed
}

func mix64(z uint64) uint64 {
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func mix32(z uint64) int32 {
	z = (z ^ (z >> 33)) * 0x62a9d9ed799705f5
	hi := ((z ^ (z >> 28)) * 0xcb24d0a5c88c35b3) >> 32 // os 32 bits altos
	if hi > math.MaxUint32 {
		panic("zone: deslocamento de 32 bits passou de 32 bits")
	}
	return asInt32(uint32(hi))
}

// asInt32 reinterpreta os 32 bits de v como int32 com sinal (complemento de dois),
// sem conversão fora da faixa.
func asInt32(v uint32) int32 {
	if v <= math.MaxInt32 {
		return int32(v)
	}
	w := ^v // v >= 2^31, então ^v <= MaxInt32 e o valor com sinal é -^v - 1
	if w > math.MaxInt32 {
		panic("zone: complemento fora da faixa")
	}
	return -int32(w) - 1
}

// asUint32 é a inversa de asInt32: os 32 bits de x, como o uint32(x).
func asUint32(x int32) uint32 {
	if x >= 0 {
		return uint32(x)
	}
	y := -(x + 1) // x < 0, então y = -x - 1 está em [0, MaxInt32]
	if y < 0 {
		panic("zone: complemento fora da faixa")
	}
	return ^uint32(y)
}

func (r *rng) uint64() uint64 { return mix64(r.next()) }

func (r *rng) int32() int32 { return mix32(r.next()) }

// intn é um inteiro em [0, bound) por rejeição sem viés; bound > 0.
func (r *rng) intn(bound int) int {
	if bound <= 0 {
		panic("zone: bound must be positive")
	}
	if bound > math.MaxInt32 {
		panic("zone: bound must fit in int32 (intn)")
	}
	x := r.int32()
	b := int32(bound)
	m := b - 1
	if b&m == 0 {
		return int(x & m)
	}
	u := asInt32(asUint32(x) >> 1) // deslocamento lógico: sempre >= 0
	for {
		x = u % b
		if u+m-x >= 0 {
			return int(x)
		}
		u = asInt32(asUint32(r.int32()) >> 1)
	}
}

func (r *rng) float64() float64 { return float64(r.uint64()>>11) * (1.0 / (1 << 53)) }

func (r *rng) bool() bool { return r.int32() < 0 }
