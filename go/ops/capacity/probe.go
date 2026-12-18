// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package capacity

import (
	"bufio"
	"errors"
	"io"
	"math"
	"runtime"
	"strconv"
	"strings"
)

// Probe measures this host. dataDir is where the stack keeps its data (the
// filesystem whose free space counts).
func Probe(dataDir string) (Host, error) {
	return probeWith(dataDir, diskInodes, memory)
}

// probeWith junta as sondas do sistema; qualquer erro devolve Host vazio, nunca parcial.
func probeWith(dataDir string, disk func(string) (int64, int64, int64, int64, error), mem func() (int64, int64, error)) (Host, error) {
	h := Host{CPUs: runtime.NumCPU()}
	var err error
	if h.DiskTotal, h.DiskFree, h.Inodes, h.InodesFree, err = disk(dataDir); err != nil {
		return Host{}, err
	}
	if h.Mem, h.MemAvailable, err = mem(); err != nil {
		return Host{}, err
	}
	return h, nil
}

// mulClamp multiplies two counts from the kernel without overflowing int64.
func mulClamp(a, b uint64) int64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	p := a * b
	if p > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(p)
}

// parseMeminfo reads MemTotal and MemAvailable (kB) from /proc/meminfo text.
func parseMeminfo(r io.Reader) (total, avail int64, err error) {
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		n, perr := strconv.ParseInt(f[1], 10, 64)
		if perr != nil || n < 0 || n > math.MaxInt64>>10 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = n << 10
		case "MemAvailable:":
			avail = n << 10
		}
	}
	if total == 0 {
		return 0, 0, errors.New("capacity: MemTotal ausente em /proc/meminfo")
	}
	return total, avail, sc.Err()
}
