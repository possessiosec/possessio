// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package sockowner names the executable that holds a socket, from the
// /proc/<pid>/fd links (BK-N200). It only reads. An unprivileged reader sees
// only its own account's processes, so an inode it cannot place is reported
// as unknown, never guessed. Where /proc does not exist nothing is found.
package sockowner

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Bounds of one lookup, so a host with many processes or descriptors costs
// a known amount (BK-N22).
const (
	MaxPIDs      = 8192
	MaxFDsPerPID = 4096
)

// Lookup returns, for each wanted socket inode, the path of the executable
// of the first process found holding it. proc is the proc mount ("/proc").
func Lookup(proc string, want map[uint64]bool) map[uint64]string {
	out := map[uint64]string{}
	if len(want) == 0 {
		return out
	}
	d, err := os.Open(filepath.Clean(proc)) // a montagem do /proc, fixa no chamador
	if err != nil {
		return out
	}
	names, _ := d.Readdirnames(MaxPIDs * 2) // erro parcial: o que veio basta, nada é adivinhado
	_ = d.Close()                           // só leitura
	pids := 0
	for _, n := range names {
		if len(out) == len(want) || pids >= MaxPIDs {
			break
		}
		if _, err := strconv.ParseUint(n, 10, 32); err != nil {
			continue
		}
		pids++
		holds := socketsOf(filepath.Join(proc, n, "fd"), want)
		if len(holds) == 0 {
			continue
		}
		exe, err := os.Readlink(filepath.Join(proc, n, "exe"))
		if err != nil || exe == "" {
			continue
		}
		exe = strings.TrimSuffix(exe, " (deleted)")
		for _, in := range holds {
			if _, ok := out[in]; !ok {
				out[in] = exe
			}
		}
	}
	return out
}

func socketsOf(fdDir string, want map[uint64]bool) []uint64 {
	d, err := os.Open(filepath.Clean(fdDir)) // /proc/<pid>/fd de um pid numérico
	if err != nil {
		return nil
	}
	names, _ := d.Readdirnames(MaxFDsPerPID) // erro parcial: o que veio basta
	_ = d.Close()                            // só leitura
	var out []uint64
	for _, n := range names {
		l, err := os.Readlink(filepath.Join(fdDir, n))
		if err != nil || !strings.HasPrefix(l, "socket:[") || !strings.HasSuffix(l, "]") {
			continue
		}
		in, err := strconv.ParseUint(l[len("socket:["):len(l)-1], 10, 64)
		if err == nil && want[in] {
			out = append(out, in)
		}
	}
	return out
}
