// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"syscall"
)

func owner(fi fs.FileInfo) (uid, gid int) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid)
	}
	return 0, 0
}

// device tells two disks (or mounts) apart; only compared for equality, so it keeps the kernel number as text (its
// type differs between systems). Empty when unknown: two unknowns compare equal, and the second folder is refused.
func device(fi fs.FileInfo) string {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprint(st.Dev)
	}
	return ""
}

// flock takes the lock without waiting; the kernel drops it with the process.
func flock(f *os.File) error {
	u := f.Fd()
	if u > math.MaxInt32 { // descritor do kernel: abaixo de RLIMIT_NOFILE, sempre cabe em int
		return errors.New("backup: lock descriptor out of range")
	}
	return syscall.Flock(int(u), syscall.LOCK_EX|syscall.LOCK_NB)
}
