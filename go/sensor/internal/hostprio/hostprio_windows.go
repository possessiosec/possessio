// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package hostprio lowers the sensor's CPU and I/O priority (BK-N22).
package hostprio

import "syscall"

const processModeBackgroundBegin = 0x00100000

// Lower puts the process in background mode (low CPU, I/O and memory
// priority), available since Windows Vista and Server 2008.
func Lower() error {
	k := syscall.NewLazyDLL("kernel32.dll")
	cur, _, _ := k.NewProc("GetCurrentProcess").Call()
	r, _, err := k.NewProc("SetPriorityClass").Call(cur, processModeBackgroundBegin)
	if r == 0 {
		return err
	}
	return nil
}
