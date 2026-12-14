// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package capacity

import (
	"os"

	"golang.org/x/sys/unix"
)

func diskInodes(dir string) (total, free, files, ffree int64, err error) {
	var st unix.Statfs_t
	if err = unix.Statfs(dir, &st); err != nil {
		return 0, 0, 0, 0, err
	}
	if st.Bsize <= 0 {
		return 0, 0, 0, 0, os.ErrInvalid
	}
	bs := uint64(st.Bsize) // positive, checked above
	return mulClamp(st.Blocks, bs), mulClamp(st.Bavail, bs), mulClamp(st.Files, 1), mulClamp(st.Ffree, 1), nil
}

func memory() (total, avail int64, err error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, err
	}
	total, avail, err = parseMeminfo(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return total, avail, err
}
