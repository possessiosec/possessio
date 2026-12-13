// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package hostprio lowers the sensor's CPU and I/O priority (BK-N22).
package hostprio

import (
	"os"
	"strconv"
	"syscall"
)

const (
	ioprioWhoProcess = 1
	ioprioClassIdle  = 3
	ioprioClassShift = 13
)

// Lower sets nice 19 and the idle I/O class on every thread. On Linux both
// are per thread, and threads created later inherit them. The service unit
// sets the same (Nice=19, IOSchedulingClass=idle) as the first line of defense.
func Lower() error {
	tids := []int{0}
	if ents, err := os.ReadDir("/proc/self/task"); err == nil {
		tids = tids[:0]
		for _, e := range ents {
			if n, err := strconv.Atoi(e.Name()); err == nil {
				tids = append(tids, n)
			}
		}
	}
	var first error
	for _, tid := range tids {
		if err := syscall.Setpriority(syscall.PRIO_PROCESS, tid, 19); err != nil && first == nil {
			first = err
		}
		if _, _, e := syscall.Syscall(syscall.SYS_IOPRIO_SET, ioprioWhoProcess, uintptr(tid), ioprioClassIdle<<ioprioClassShift); e != 0 && first == nil {
			first = e
		}
	}
	return first
}
