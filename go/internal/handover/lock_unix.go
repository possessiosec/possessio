// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package handover

import (
	"errors"
	"os"
	"syscall"
)

// tryLock takes the exclusive advisory lock of f without waiting. The kernel drops it when the process ends, however
// it ends, so a crash never leaves the next one waiting.
func tryLock(f *os.File) (bool, error) {
	c, err := f.SyscallConn()
	if err != nil {
		return false, err
	}
	var lerr error
	if err := c.Control(func(fd uintptr) { lerr = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB) }); err != nil {
		return false, err
	}
	if errors.Is(lerr, syscall.EWOULDBLOCK) || errors.Is(lerr, syscall.EINTR) {
		return false, nil
	}
	return lerr == nil, lerr
}
