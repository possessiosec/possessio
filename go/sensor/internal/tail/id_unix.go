// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package tail

import (
	"io/fs"
	"syscall"
)

func fileID(fi fs.FileInfo) FileID {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		// Dev é int32 no macOS e uint64 no Linux; o valor só identifica o arquivo, nunca indexa nem dimensiona.
		return FileID{Dev: idBits(st.Dev), Ino: idBits(st.Ino)}
	}
	return FileID{}
}

// idBits leva Dev e Ino de qualquer unix para uint64 sem conversão fora da faixa. Não negativo fica como
// está; negativo (só um Dev int32) vira ^v com o bit 63 ligado, que é injetivo e não colide com os demais.
func idBits[T ~int32 | ~int64 | ~uint32 | ~uint64](v T) uint64 {
	if v >= 0 {
		return uint64(v)
	}
	w := ^v // v < 0, então ^v = -v - 1 >= 0
	if w < 0 {
		return 0
	}
	return uint64(w) | 1<<63
}

// keepOpen says whether the tailer may hold the file between polls.
const keepOpen = true
