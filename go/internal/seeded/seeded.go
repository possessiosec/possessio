// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package seeded é um gerador pseudoaleatório repetível pela semente, para sorteios de laboratório, de bateria e
// de teste que precisam sair iguais em outra rodada (bootstrap, ordem de cenários, casos embaralhados). Não serve
// para segredo, chave, nonce ou token: para isso, crypto/rand. Fica fora de math/rand para que o uso seja explícito
// e o gerador seja o mesmo em todo toolchain.
package seeded

import "math"

// Rand é um SplitMix64: estado de 64 bits, período 2^64, saída sem viés visível para sorteio de casos.
type Rand struct{ s uint64 }

// New devolve um gerador que começa na semente dada.
func New(seed uint64) *Rand { return &Rand{s: seed} }

// Uint64 devolve o próximo valor de 64 bits.
func (r *Rand) Uint64() uint64 {
	r.s += 0x9e3779b97f4a7c15
	z := r.s
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// IntN devolve um inteiro em [0, n), sem viés de módulo. Pânico se n <= 0, como math/rand.
func (r *Rand) IntN(n int) int {
	if n <= 0 {
		panic("seeded: IntN com n <= 0")
	}
	bound := uint64(n)
	limit := -bound % bound // 2^64 mod n: valores abaixo disso dariam viés
	for {
		v := r.Uint64()
		if v < limit {
			continue
		}
		x := v % bound // x < n, que cabe em int
		if x > math.MaxInt {
			panic("seeded: resto fora da faixa de int")
		}
		return int(x)
	}
}

// Float64 devolve um real em [0, 1).
func (r *Rand) Float64() float64 { return float64(r.Uint64()>>11) * (1.0 / (1 << 53)) }

// NormFloat64 devolve uma amostra da normal padrão (Box-Muller).
func (r *Rand) NormFloat64() float64 {
	u := 1 - r.Float64() // (0, 1]: o log não vê zero
	v := r.Float64()
	return math.Sqrt(-2*math.Log(u)) * math.Cos(2*math.Pi*v)
}

// Shuffle embaralha n elementos com Fisher-Yates, trocando-os por swap.
func (r *Rand) Shuffle(n int, swap func(i, j int)) {
	for i := n - 1; i > 0; i-- {
		swap(i, r.IntN(i+1))
	}
}
