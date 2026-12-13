// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
)

// Precision é o p do HyperLogLog: 2^16 registradores de um byte (64 KiB), erro padrão 1,04/√65536 ≈ 0,41%, e
// contagem linear, quase exata, até 350 mil aparelhos (BK-LC21).
const Precision = 16

const registers = 1 << Precision

// linearThreshold é o limiar do HyperLogLog++ para p = 16.
const linearThreshold = 350000

// HLL é o contador de aparelhos distintos. Guarda só registradores, nunca o identificador nem o hash inteiro, e
// junta réplicas pelo máximo de cada registrador (BK-LC22).
type HLL struct{ reg []byte }

// NewHLL começa vazio.
func NewHLL() *HLL { return &HLL{reg: make([]byte, registers)} }

// HLLFromBytes lê os registradores de um estado gravado ou de outra réplica.
func HLLFromBytes(b []byte) (*HLL, error) {
	if len(b) != registers {
		return nil, errors.New("license: registradores com tamanho errado")
	}
	for _, r := range b {
		if r > 64-Precision+1 {
			return nil, errors.New("license: registrador fora da faixa")
		}
	}
	return &HLL{reg: append([]byte(nil), b...)}, nil
}

// Bytes devolve uma cópia dos registradores.
func (h *HLL) Bytes() []byte { return append([]byte(nil), h.reg...) }

// rankOf é a posição do primeiro bit 1 de w, contada a partir de 1 (w=0 dá 65). O valor cabe num byte; a faixa
// é conferida aqui para a conversão ficar explícita (gosec G115).
func rankOf(w uint64) uint8 {
	n := bits.LeadingZeros64(w) + 1
	if n > math.MaxUint8 {
		n = math.MaxUint8
	}
	return uint8(n)
}

// AddHash conta um hash de 64 bits.
func (h *HLL) AddHash(x uint64) {
	idx := x >> (64 - Precision)
	w := x<<Precision | 1<<(Precision-1) // a sentinela limita o rank a 64-p+1
	rank := rankOf(w)
	if rank > h.reg[idx] {
		h.reg[idx] = rank
	}
}

// AddDigest conta os 8 primeiros bytes de um SHA-256.
func (h *HLL) AddDigest(d [32]byte) { h.AddHash(binary.BigEndian.Uint64(d[:8])) }

// Merge junta outra réplica.
func (h *HLL) Merge(o *HLL) {
	for i, r := range o.reg {
		if r > h.reg[i] {
			h.reg[i] = r
		}
	}
}

// Estimate é a estimativa de distintos, com contagem linear enquanto ela é a melhor (Flajolet et al. 2007).
func (h *HLL) Estimate() int64 {
	m := float64(registers)
	sum, zeros := 0.0, 0
	for _, r := range h.reg {
		sum += math.Ldexp(1, -int(r))
		if r == 0 {
			zeros++
		}
	}
	// contagem linear enquanto ela fica abaixo do limiar empírico do HyperLogLog++ para p = 16 (Heule et al. 2013,
	// apêndice): abaixo dele ela erra menos que a estimativa bruta, que tem viés até cerca de 5m
	if zeros > 0 {
		if lc := m * math.Log(m/float64(zeros)); lc <= linearThreshold {
			return int64(math.Round(lc))
		}
	}
	alpha := 0.7213 / (1 + 1.079/m)
	return int64(math.Round(alpha * m * m / sum))
}
