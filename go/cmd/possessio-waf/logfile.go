// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// logOutput is where serve logs: the standard output and, with -log-file, also that file. The default install does not
// use -log-file: the log reaches the console through the journal and the host unit possessio-waf-log (BK-CO22), because
// the AppArmor profile refused write() even with an append-only rule. The file is opened for append without O_CREAT;
// a missing file is an error.
func logOutput(path string) (io.Writer, func(), error) {
	if path == "" {
		return os.Stdout, func() {}, nil
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("-log-file: %w (the installer creates it)", err)
	}
	return io.MultiWriter(os.Stdout, f), func() { _ = f.Close() }, nil
}
