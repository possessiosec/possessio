// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package dnsq asks one configured resolver for the A or AAAA records of one
// name and returns the addresses with the smallest TTL of the answer
// (host-containment.md BK-N212). It exists because the fence must resolve
// allowed names itself, only through the resolvers in its local
// configuration, and keep each answer only for its lifetime; the standard
// resolver neither pins the server nor reports TTLs.
//
// Answers come from the network and are parsed strictly and with bounds: a
// reply that does not echo the question, carries the wrong id, or does not
// fit is refused as a whole.
package dnsq

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Record types asked.
const (
	TypeA     uint16 = 1
	TypeAAAA  uint16 = 28
	TypeCNAME uint16 = 5
	classIN   uint16 = 1
)

// Limits.
const (
	MaxAnswers = 256
	maxUDP     = 1232
)

// Errors.
var (
	ErrName      = errors.New("dnsq: invalid name")
	ErrMalformed = errors.New("dnsq: malformed answer")
	ErrRcode     = errors.New("dnsq: resolver answered an error")
)

// ValidName says whether s is a hostname the fence may resolve: letters,
// digits and hyphens in labels of 1 to 63, at least two labels, 253 at most,
// no wildcard. The caller lower-cases it first.
func ValidName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Build returns the query message for name and type with id.
func Build(id uint16, name string, qtype uint16) ([]byte, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if !ValidName(name) {
		return nil, ErrName
	}
	b := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)
	for _, l := range strings.Split(name, ".") {
		n, ok := labelLen[len(l)]
		if !ok {
			return nil, ErrName
		}
		b = append(b, n)
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, classIN)
	return b, nil
}

// labelLen maps the length of a valid label (1 to 63) to its wire byte,
// without a narrowing conversion.
var labelLen = func() map[int]byte {
	m := map[int]byte{}
	for i := byte(1); i <= 63; i++ {
		m[int(i)] = i
	}
	return m
}()

// Parse reads an answer to the query q. It returns the addresses of type
// qtype in the answer section (CNAME chains are followed implicitly: every
// record of the asked type in the answer counts) and the smallest TTL among
// the records used.
func Parse(msg, q []byte, qtype uint16) ([]netip.Addr, time.Duration, error) {
	if len(msg) < 12 || len(q) < 12 {
		return nil, 0, ErrMalformed
	}
	if binary.BigEndian.Uint16(msg[0:]) != binary.BigEndian.Uint16(q[0:]) {
		return nil, 0, ErrMalformed
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 || flags&0x7800 != 0 { // must be a response to a standard query
		return nil, 0, ErrMalformed
	}
	if rc := flags & 0x000f; rc != 0 {
		if rc == 3 { // NXDOMAIN: no address, not an error of the resolver
			return nil, 0, nil
		}
		return nil, 0, ErrRcode
	}
	qd, an := binary.BigEndian.Uint16(msg[4:]), binary.BigEndian.Uint16(msg[6:])
	if qd != 1 || int(an) > MaxAnswers {
		return nil, 0, ErrMalformed
	}
	qsec := q[12:]
	if len(msg) < 12+len(qsec) || string(lower(msg[12:12+len(qsec)])) != string(lower(qsec)) {
		return nil, 0, ErrMalformed // the question must come back exactly as asked
	}
	off := 12 + len(qsec)
	var out []netip.Addr
	var ttl uint32
	first := true
	for i := 0; i < int(an); i++ {
		n, err := skipName(msg, off)
		if err != nil {
			return nil, 0, err
		}
		off = n
		if off+10 > len(msg) {
			return nil, 0, ErrMalformed
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		class := binary.BigEndian.Uint16(msg[off+2:])
		rttl := binary.BigEndian.Uint32(msg[off+4:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, 0, ErrMalformed
		}
		rd := msg[off : off+rdlen]
		off += rdlen
		if class != classIN || typ != qtype {
			continue
		}
		var a netip.Addr
		switch {
		case typ == TypeA && rdlen == 4:
			a = netip.AddrFrom4([4]byte{rd[0], rd[1], rd[2], rd[3]})
		case typ == TypeAAAA && rdlen == 16:
			var x [16]byte
			copy(x[:], rd)
			a = netip.AddrFrom16(x)
		default:
			return nil, 0, ErrMalformed
		}
		if rttl > 1<<31-1 { // RFC 2181 §8: treat as zero
			rttl = 0
		}
		if first || rttl < ttl {
			ttl, first = rttl, false
		}
		out = append(out, a)
	}
	return out, time.Duration(ttl) * time.Second, nil
}

func lower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// skipName walks a (possibly compressed) name and returns the offset after
// it in the record. Pointers may only go backwards, at most 64 of them.
func skipName(msg []byte, off int) (int, error) {
	for hops := 0; ; {
		if off >= len(msg) {
			return 0, ErrMalformed
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return 0, ErrMalformed
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			if ptr >= off || hops > 64 {
				return 0, ErrMalformed
			}
			// The record continues after the two pointer bytes; the target only
			// needs to be a valid name, which is checked by walking it.
			if _, err := walkPointer(msg, ptr, hops+1); err != nil {
				return 0, err
			}
			return off + 2, nil
		case l&0xc0 != 0:
			return 0, ErrMalformed
		default:
			off += 1 + l
		}
	}
}

func walkPointer(msg []byte, off, hops int) (int, error) {
	start := off
	for {
		if off >= len(msg) || hops > 64 {
			return 0, ErrMalformed
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return 0, ErrMalformed
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			if ptr >= start {
				return 0, ErrMalformed
			}
			off, start = ptr, ptr
			hops++
		case l&0xc0 != 0:
			return 0, ErrMalformed
		default:
			off += 1 + l
		}
	}
}

// Query asks server (an address and port, usually 53) over UDP, and over
// TCP when the answer is truncated.
func Query(server netip.AddrPort, name string, qtype uint16, timeout time.Duration) ([]netip.Addr, time.Duration, error) {
	var idb [2]byte
	if _, err := io.ReadFull(rand.Reader, idb[:]); err != nil {
		return nil, 0, err
	}
	q, err := Build(binary.BigEndian.Uint16(idb[:]), name, qtype)
	if err != nil {
		return nil, 0, err
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	c, err := net.DialTimeout("udp", server.String(), timeout)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = c.Close() }() // consulta terminada; o erro de fechar não muda a resposta
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(q); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, maxUDP)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, 0, err
		}
		msg := buf[:n]
		if n < 12 || binary.BigEndian.Uint16(msg) != binary.BigEndian.Uint16(q) {
			continue // not ours: keep waiting until the deadline
		}
		if binary.BigEndian.Uint16(msg[2:])&0x0200 != 0 { // TC
			return queryTCP(server, q, qtype, timeout)
		}
		return Parse(msg, q, qtype)
	}
}

func queryTCP(server netip.AddrPort, q []byte, qtype uint16, timeout time.Duration) ([]netip.Addr, time.Duration, error) {
	c, err := net.DialTimeout("tcp", server.String(), timeout)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = c.Close() }() // consulta terminada
	_ = c.SetDeadline(time.Now().Add(timeout))
	n := len(q)
	if n < 0 || n > maxUDP {
		return nil, 0, ErrName
	}
	out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+n), uint16(n))
	out = append(out, q...)
	if _, err := c.Write(out); err != nil {
		return nil, 0, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, 0, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, msg); err != nil {
		return nil, 0, err
	}
	return Parse(msg, q, qtype)
}
