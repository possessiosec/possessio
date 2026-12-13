// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package tier

import (
	"fmt"
	"syscall"
	"unsafe"
)

type osVersionInfo struct {
	size, major, minor, build, platform uint32
	csd                                 [128]uint16
}

// HostRelease returns "major.minor.build" from RtlGetVersion, which, unlike
// GetVersion, is not affected by the application manifest.
func HostRelease() string {
	proc := syscall.NewLazyDLL("ntdll.dll").NewProc("RtlGetVersion")
	if proc.Find() != nil {
		return ""
	}
	var v osVersionInfo
	v.size = uint32(unsafe.Sizeof(v))
	proc.Call(uintptr(unsafe.Pointer(&v)))
	return fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.build)
}
