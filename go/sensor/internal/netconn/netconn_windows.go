// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package netconn

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"unsafe"
)

var procGetTcpTable = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetTcpTable")

const (
	mibTCPStateEstab        = 5
	errorInsufficientBuffer = 122
)

// Established reads the IPv4 TCP table with GetTcpTable (Windows Server
// 2008 R2 and later). IPv6 is not read yet.
func Established() ([]Conn, error) {
	if err := procGetTcpTable.Find(); err != nil {
		return nil, err
	}
	size := uint32(16 * 1024)
	for i := 0; i < 4; i++ {
		buf := make([]byte, size)
		r, _, _ := procGetTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if r == errorInsufficientBuffer {
			continue
		}
		if r != 0 {
			return nil, syscall.Errno(r)
		}
		return parseTable(buf[:size])
	}
	return nil, errors.New("netconn: tcp table keeps growing")
}

// parseTable reads MIB_TCPTABLE: a count, then rows of five uint32 (state,
// local address, local port, remote address, remote port). Addresses and
// ports are in network order in memory.
func parseTable(b []byte) ([]Conn, error) {
	if len(b) < 4 {
		return nil, errors.New("netconn: short table")
	}
	n := int(binary.LittleEndian.Uint32(b))
	var out []Conn
	for i := 0; i < n; i++ {
		off := 4 + i*20
		if off+20 > len(b) {
			break
		}
		row := b[off : off+20]
		if binary.LittleEndian.Uint32(row) != mibTCPStateEstab {
			continue
		}
		la := netip.AddrFrom4([4]byte{row[4], row[5], row[6], row[7]})
		lp := uint16(row[8])<<8 | uint16(row[9])
		ra := netip.AddrFrom4([4]byte{row[12], row[13], row[14], row[15]})
		rp := uint16(row[16])<<8 | uint16(row[17])
		out = append(out, Conn{Local: netip.AddrPortFrom(la, lp), Remote: netip.AddrPortFrom(ra, rp)})
	}
	return out, nil
}
