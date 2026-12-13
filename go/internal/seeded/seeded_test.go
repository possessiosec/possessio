// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package seeded

import (
	"math"
	"testing"
)

func TestSameSeedSameStream(t *testing.T) {
	a, b, c := New(42), New(42), New(43)
	differs := false
	for i := 0; i < 1000; i++ {
		x, y, z := a.Uint64(), b.Uint64(), c.Uint64()
		if x != y {
			t.Fatalf("passo %d: mesma semente deu %d e %d", i, x, y)
		}
		if x != z {
			differs = true
		}
	}
	if !differs {
		t.Fatal("sementes diferentes deram a mesma sequência")
	}
}

func TestIntNRangeAndSpread(t *testing.T) {
	r := New(1)
	const n, draws = 7, 70000
	var count [n]int
	for i := 0; i < draws; i++ {
		v := r.IntN(n)
		if v < 0 || v >= n {
			t.Fatalf("IntN(%d) = %d", n, v)
		}
		count[v]++
	}
	for k, c := range count {
		if c < draws/n*9/10 || c > draws/n*11/10 {
			t.Errorf("valor %d saiu %d vezes em %d (esperado perto de %d)", k, c, draws, draws/n)
		}
	}
	if got := New(5).IntN(1); got != 0 {
		t.Fatalf("IntN(1) = %d", got)
	}
}

func TestIntNPanicsOnNonPositive(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("IntN(0) não deu pânico")
		}
	}()
	New(1).IntN(0)
}

func TestFloatAndNormal(t *testing.T) {
	r := New(9)
	const draws = 100000
	sum, sq := 0.0, 0.0
	for i := 0; i < draws; i++ {
		f := r.Float64()
		if f < 0 || f >= 1 {
			t.Fatalf("Float64 = %v", f)
		}
		z := r.NormFloat64()
		if math.IsNaN(z) || math.IsInf(z, 0) {
			t.Fatalf("NormFloat64 = %v", z)
		}
		sum += z
		sq += z * z
	}
	mean, variance := sum/draws, sq/draws-(sum/draws)*(sum/draws)
	if math.Abs(mean) > 0.02 || math.Abs(variance-1) > 0.03 {
		t.Fatalf("normal com média %.4f e variância %.4f", mean, variance)
	}
}

func TestShuffleIsPermutation(t *testing.T) {
	s := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	New(3).Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
	seen := map[int]bool{}
	for _, v := range s {
		seen[v] = true
	}
	if len(seen) != 10 {
		t.Fatalf("Shuffle perdeu elementos: %v", s)
	}
}
