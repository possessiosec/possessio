// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package capacity

import (
	"math"

	"golang.org/x/sys/unix"
)

func diskInodes(dir string) (total, free, files, ffree int64, err error) {
	var st unix.Statfs_t
	if err = unix.Statfs(dir, &st); err != nil {
		return 0, 0, 0, 0, err
	}
	bs := uint64(st.Bsize)
	return mulClamp(st.Blocks, bs), mulClamp(st.Bavail, bs), mulClamp(st.Files, 1), mulClamp(st.Ffree, 1), nil
}

func memory() (total, avail int64, err error) {
	n, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0, 0, err
	}
	if n > math.MaxInt64 {
		return math.MaxInt64, 0, nil
	}
	return int64(n), 0, nil
}
