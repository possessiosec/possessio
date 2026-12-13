// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build windows

package fim

import (
	"io"
	"io/fs"
	"os"
)

func openReadOnly(p string) (io.ReadCloser, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errNotRegular
	}
	return f, nil
}

// Windows has no numeric owner in FileInfo; ACLs are out of the first release.
func owner(fs.FileInfo) (int, int) { return -1, -1 }
