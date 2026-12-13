// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package fim

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// openReadOnly opens without following a symlink swapped in after the walk
// and without blocking on a FIFO (BK-N20).
func openReadOnly(p string) (io.ReadCloser, error) {
	f, err := os.OpenFile(filepath.Clean(p), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // árvore monitorada, sem seguir symlink
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		_ = f.Close() // só leitura
		return nil, errNotRegular
	}
	return f, nil
}

func owner(info fs.FileInfo) (int, int) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid)
	}
	return -1, -1
}
