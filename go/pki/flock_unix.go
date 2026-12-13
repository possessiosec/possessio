// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package pki

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"syscall"
)

// lockFile segura flock exclusivo em path (criado 0600) até unlock; o kernel solta se o processo morrer.
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR|os.O_CREATE, 0o600) // trava ao lado do estado
	if err != nil {
		return nil, err
	}
	u := f.Fd()
	if u > math.MaxInt32 { // descritor do kernel: abaixo de RLIMIT_NOFILE, sempre cabe em int
		_ = f.Close()
		return nil, errors.New("pki: descritor da trava fora da faixa")
	}
	fd := int(u)
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
