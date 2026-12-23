// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// In the hosts scope a ban, an unban and the reconciliation each read a custom rule, change its address set and write
// it back. fail2ban runs the action of a jail while the 15-minute timer may reconcile the same jail: without a lock,
// the second write would drop the address the first one added (BK-BAN36). One exclusive lock per server serialises
// them; it is held for one command, at most lockWait to get it. A ban that cannot get it in time goes on the whole
// zone (an IP Access rule needs no lock) instead of failing; unban, sync and purge fail and are retried.
var lockWait = 60 * time.Second

// errLockBusy is a lock another run holds past lockWait.
var errLockBusy = errors.New("busy")

// defaultLockPath is the lock in the first directory that only this user or root can write. Not /run/lock nor
// /tmp: they are writable by every local user, who could create the file first and stop every ban at Cloudflare.
func defaultLockPath() string {
	if p := lockPathIn([]string{"/run", os.TempDir()}); p != "" {
		return p
	}
	return "/run/possessio-cfban.lock" // fails to open: an error, never a lock others can take
}

// lockPathIn returns the lock path in the first of dirs that is a directory owned by this user or root and not
// writable by group or others; "" when none is.
func lockPathIn(dirs []string) string {
	for _, d := range dirs {
		fi, err := os.Stat(d)
		if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || (int(st.Uid) != os.Geteuid() && st.Uid != 0) {
			continue
		}
		return filepath.Join(d, "possessio-cfban.lock")
	}
	return ""
}

// lockFile takes the exclusive lock at path and returns the function that releases it. The file is opened without
// following a link and must belong to the user running this, so another local user cannot plant it nor hold it.
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, errors.New("lock file " + path + ": cannot open")
	}
	fi, err := f.Stat()
	var st *syscall.Stat_t
	ok := false
	if err == nil {
		st, ok = fi.Sys().(*syscall.Stat_t)
	}
	if !ok || !fi.Mode().IsRegular() || int(st.Uid) != os.Geteuid() {
		_ = f.Close()
		return nil, errors.New("lock file " + path + ": not a regular file of this user")
	}
	deadline := time.Now().Add(lockWait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = f.Close()
			return nil, errors.New("lock file " + path + ": cannot lock")
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("lock file %s: %w", path, errLockBusy)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
