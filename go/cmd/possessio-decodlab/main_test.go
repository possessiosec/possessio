// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import "testing"

// allBytes tem os 256 valores de byte, cada um na sua posição: o sorteio de byte do laboratório segue o mesmo de
// byte(r.IntN(256)), sem a conversão.
func TestAllBytesInOrder(t *testing.T) {
	for i, b := range allBytes {
		if int(b) != i {
			t.Fatalf("allBytes[%d] = %d", i, b)
		}
	}
}
