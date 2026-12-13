// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki_test

import (
	"crypto/sha256"
	"encoding/binary"
)

// detRand é o gerador da variação de validade nos testes: determinístico (a mesma semente dá a mesma
// sequência, então o teste é reprodutível) e sem math/rand. Cada Float64 sai de SHA-256(semente || contador).
type detRand struct{ seed, n uint64 }

func newDetRand(seed uint64) *detRand { return &detRand{seed: seed} }

// Float64 devolve um valor em [0, 1) com 53 bits, como o *math/rand/v2.Rand.
func (r *detRand) Float64() float64 {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], r.seed)
	binary.BigEndian.PutUint64(b[8:], r.n)
	r.n++
	h := sha256.Sum256(b[:])
	return float64(binary.BigEndian.Uint64(h[:8])>>11) / (1 << 53)
}
