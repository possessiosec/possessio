// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package netconn lists the host's established TCP connections without
// privileges: /proc/net/tcp and /proc/net/tcp6 on Linux, GetTcpTable on
// Windows (IPv4). It only reads; it never changes a socket (BK-N101).
package netconn

import (
	"bufio"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// Conn is one established TCP connection.
type Conn struct {
	Local  netip.AddrPort
	Remote netip.AddrPort
	// UID and Inode come from /proc/net/tcp; zero where the source has none
	// (Windows). The inode lets a privileged reader find the owning process.
	UID   uint32
	Inode uint64
}

// ErrUnsupported is returned by Established where no source exists.
var ErrUnsupported = errors.New("netconn: unsupported platform")

const maxLines = 1 << 20

// ParseProc parses the /proc/net/tcp or /proc/net/tcp6 format and returns
// the ESTABLISHED (state 01) connections. Malformed lines are skipped.
func ParseProc(r io.Reader) ([]Conn, error) {
	var out []Conn
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 64*1024)
	n := 0
	for sc.Scan() {
		n++
		if n > maxLines {
			break
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 || !strings.HasSuffix(f[0], ":") || f[3] != "01" {
			continue
		}
		l, ok1 := parseHexAddrPort(f[1])
		rm, ok2 := parseHexAddrPort(f[2])
		if !ok1 || !ok2 {
			continue
		}
		c := Conn{Local: l, Remote: rm}
		if len(f) >= 10 {
			if u, err := strconv.ParseUint(f[7], 10, 32); err == nil {
				c.UID = uint32(u)
			}
			if in, err := strconv.ParseUint(f[9], 10, 64); err == nil {
				c.Inode = in
			}
		}
		out = append(out, c)
	}
	return out, sc.Err()
}

// parseHexAddrPort reads "0100007F:0050": the address is a sequence of
// 32-bit words in host (little-endian) order, the port is big-endian hex.
func parseHexAddrPort(s string) (netip.AddrPort, bool) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(s[:i])
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(s[i+1:], 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for w := 0; w < len(raw); w += 4 {
		raw[w], raw[w+1], raw[w+2], raw[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	var a netip.Addr
	if len(raw) == 4 {
		a = netip.AddrFrom4([4]byte{raw[0], raw[1], raw[2], raw[3]})
	} else {
		var b [16]byte
		copy(b[:], raw)
		a = netip.AddrFrom16(b).Unmap()
	}
	return netip.AddrPortFrom(a, uint16(port)), true
}

// ParseListen returns the local ports in LISTEN (state 0A) in the
// /proc/net/tcp or /proc/net/tcp6 format. Malformed lines are skipped.
func ParseListen(r io.Reader) (map[uint16]bool, error) {
	out := map[uint16]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 64*1024)
	n := 0
	for sc.Scan() {
		n++
		if n > maxLines {
			break
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 || !strings.HasSuffix(f[0], ":") || f[3] != "0A" {
			continue
		}
		if l, ok := parseHexAddrPort(f[1]); ok {
			out[l.Port()] = true
		}
	}
	return out, sc.Err()
}
