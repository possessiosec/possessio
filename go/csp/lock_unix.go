// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package csp

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"syscall"
)

// lockFile holds an exclusive flock on path until unlock; the kernel releases it if the process dies.
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR|os.O_CREATE, 0o600) // trava dentro do diretório do operador
	if err != nil {
		return nil, err
	}
	u := f.Fd()
	if u > math.MaxInt32 { // descritor do kernel: abaixo de RLIMIT_NOFILE, sempre cabe em int
		_ = f.Close()
		return nil, errors.New("csp: descritor da trava fora da faixa")
	}
	fd := int(u)
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil // fechar solta a trava
}
