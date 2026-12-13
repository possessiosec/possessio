// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package dnsq

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestValidName(t *testing.T) {
	for _, ok := range []string{"smtp.example.com", "a-b.example.com.", "x1.y2"} {
		if !ValidName(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "localhost", "*.example.com", "-a.example.com", "a..b", "a b.com", "UPPER.com", string(make([]byte, 300))} {
		if ValidName(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

// answer builds a response to q with the given records (type, ttl, rdata).
func answer(q []byte, rcode uint16, recs ...[3]interface{}) []byte {
	m := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(m[2:], 0x8180|rcode)
	m[6], m[7] = 0, small(len(recs))
	for _, r := range recs {
		m = append(m, 0xc0, 12) // pointer to the question name
		typ, ttl, rd := r[0].(uint16), r[1].(uint32), r[2].([]byte)
		var h [10]byte
		binary.BigEndian.PutUint16(h[0:], typ)
		binary.BigEndian.PutUint16(h[2:], 1)
		binary.BigEndian.PutUint32(h[4:], ttl)
		h[8], h[9] = 0, small(len(rd))
		m = append(m, h[:]...)
		m = append(m, rd...)
	}
	return m
}

// small is a length known to fit a byte in these fixtures; anything else fails loudly.
func small(n int) byte {
	for b := byte(0); b < 255; b++ {
		if int(b) == n {
			return b
		}
	}
	panic("fixture too large")
}

func rec(typ uint16, ttl uint32, rd []byte) [3]interface{} { return [3]interface{}{typ, ttl, rd} }

// TestParseKeepsAddressesAndSmallestTTL: A records with the smallest TTL; a
// CNAME in between is skipped; names are compared case-insensitively.
func TestParseKeepsAddressesAndSmallestTTL(t *testing.T) {
	q, _ := Build(0x1234, "Mail.Example.com", TypeA)
	cname := []byte{3, 'm', 'x', '1', 0xc0, 12}
	m := answer(q, 0, rec(TypeCNAME, 30, cname), rec(TypeA, 300, []byte{203, 0, 113, 10}), rec(TypeA, 120, []byte{203, 0, 113, 11}))
	got, ttl, err := Parse(m, q, TypeA)
	if err != nil || len(got) != 2 || got[0] != netip.MustParseAddr("203.0.113.10") || ttl != 120*time.Second {
		t.Fatalf("%v %v %v", got, ttl, err)
	}
	q6, _ := Build(7, "mail.example.com", TypeAAAA)
	a6 := netip.MustParseAddr("2001:db8::25").As16()
	got, _, err = Parse(answer(q6, 0, rec(TypeAAAA, 60, a6[:])), q6, TypeAAAA)
	if err != nil || len(got) != 1 || got[0].String() != "2001:db8::25" {
		t.Fatalf("aaaa: %v %v", got, err)
	}
}

// TestParseRefuses: a forged or broken answer gives no address at all
// (BK-N212, ST-333).
func TestParseRefuses(t *testing.T) {
	q, _ := Build(0x1234, "mail.example.com", TypeA)
	good := answer(q, 0, rec(TypeA, 300, []byte{203, 0, 113, 10}))
	cases := map[string][]byte{
		"short":      good[:10],
		"wrong id":   func() []byte { m := append([]byte(nil), good...); m[1] ^= 1; return m }(),
		"not answer": func() []byte { m := append([]byte(nil), good...); m[2] &^= 0x80; return m }(),
		"other question": func() []byte {
			m := append([]byte(nil), good...)
			m[13] = 'x'
			return m
		}(),
		"servfail":      answer(q, 2),
		"bad rdlen":     answer(q, 0, rec(TypeA, 300, []byte{1, 2, 3})),
		"truncated rr":  good[:len(good)-2],
		"loop pointer":  func() []byte { m := answer(q, 0); m = append(m, 0xc0, small(len(m))); return m }(),
		"forward ptr":   func() []byte { m := answer(q, 0, rec(TypeA, 1, []byte{1, 2, 3, 4})); m[len(q)+1] = 0xff; return m }(),
		"two questions": func() []byte { m := append([]byte(nil), good...); m[5] = 2; return m }(),
	}
	for name, m := range cases {
		if name == "loop pointer" {
			binary.BigEndian.PutUint16(m[6:], 1)
		}
		if got, _, err := Parse(m, q, TypeA); err == nil && len(got) > 0 {
			t.Errorf("%s: accepted %v", name, got)
		}
	}
	if got, _, err := Parse(answer(q, 3), q, TypeA); err != nil || len(got) != 0 {
		t.Fatalf("nxdomain is an empty answer: %v %v", got, err)
	}
}

// TestQueryUsesOnlyTheGivenServer: a local stand-in resolver answers; the
// address and TTL come back.
func TestQueryUsesOnlyTheGivenServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no udp:", err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 512)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(answer(buf[:n], 0, rec(TypeA, 90, []byte{198, 51, 100, 25})), from)
	}()
	srv := netip.MustParseAddrPort(pc.LocalAddr().String())
	got, ttl, err := Query(srv, "relay.example.com", TypeA, 2*time.Second)
	if err != nil || len(got) != 1 || got[0].String() != "198.51.100.25" || ttl != 90*time.Second {
		t.Fatalf("%v %v %v", got, ttl, err)
	}
}

// TestParseMutations feeds 20000 deterministic mutations of a valid answer
// (bytes flipped, cut, repeated) to the parser: it never panics, never
// returns addresses with an error and stays bounded. It stands in for a
// Fuzz target until the CI's fuzz list (tools/ci) takes the sensor module.
func TestParseMutations(t *testing.T) {
	q, _ := Build(1, "a.example.com", TypeA)
	seed := answer(q, 0, rec(TypeA, 5, []byte{1, 2, 3, 4}), rec(TypeCNAME, 5, []byte{1, 'x', 0xc0, 12}), rec(TypeA, 9, []byte{5, 6, 7, 8}))
	x := 2463534
	next := func(n int) int { x = (x*1103515245 + 12345) & 0x7fffffff; return x % n }
	for i := 0; i < 20000; i++ {
		m := append([]byte(nil), seed...)
		for k := next(6); k >= 0; k-- {
			switch next(4) {
			case 0:
				m[next(len(m))] ^= small(next(255))
			case 1:
				m = m[:next(len(m))+1]
			case 2:
				m = append(m, m[next(len(m)):]...)
			default:
				m[next(len(m))] = 0xc0
			}
		}
		got, _, err := Parse(m, q, TypeA)
		if (err != nil && len(got) > 0) || len(got) > MaxAnswers {
			t.Fatalf("mutation %d: %v %v", i, got, err)
		}
	}
}
