// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command dnsstub is the laboratory resolver of test/egress.sh: it answers A
// queries from a file re-read on every query ("name addr[,addr] ttl" per
// line), so the test can move a name to another address (NT-93). Unknown
// names get NXDOMAIN. Never packaged.
package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func answers(path string) map[string]struct {
	addrs []netip.Addr
	ttl   uint32
} {
	out := map[string]struct {
		addrs []netip.Addr
		ttl   uint32
	}{}
	f, err := os.Open(filepath.Clean(path)) // arquivo do laboratório
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }() // só leitura
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) != 3 {
			continue
		}
		ttl, _ := strconv.ParseUint(p[2], 10, 32)
		e := out[strings.ToLower(p[0])]
		for _, s := range strings.Split(p[1], ",") {
			if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
				e.addrs = append(e.addrs, a)
			}
		}
		e.ttl = uint32(ttl)
		out[strings.ToLower(p[0])] = e
	}
	return out
}

// qname reads the question name of a query (no compression in questions).
func qname(m []byte) (string, int, bool) {
	var labels []string
	off := 12
	for off < len(m) {
		l := int(m[off])
		if l == 0 {
			return strings.ToLower(strings.Join(labels, ".")), off + 1, true
		}
		if l&0xc0 != 0 || off+1+l > len(m) {
			return "", 0, false
		}
		labels = append(labels, string(m[off+1:off+1+l]))
		off += 1 + l
	}
	return "", 0, false
}

// count maps 0..64 to the answer count field without a narrowing conversion.
var count = func() map[int]uint16 {
	m := map[int]uint16{}
	for i := uint16(0); i <= 64; i++ {
		m[int(i)] = i
	}
	return m
}()

func main() {
	listen := flag.String("listen", ":53", "udp address")
	file := flag.String("answers", "/answers.txt", "answers file")
	flag.Parse()
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	buf := make([]byte, 512)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil || n < 12 {
			continue
		}
		q := buf[:n]
		name, end, ok := qname(q)
		if !ok || end+4 > n {
			continue
		}
		qtype := binary.BigEndian.Uint16(q[end:])
		resp := append([]byte(nil), q[:end+4]...)
		binary.BigEndian.PutUint16(resp[2:], 0x8180)
		binary.BigEndian.PutUint16(resp[6:], 0)
		binary.BigEndian.PutUint16(resp[8:], 0)
		binary.BigEndian.PutUint16(resp[10:], 0)
		a, known := answers(*file)[name]
		switch {
		case !known:
			binary.BigEndian.PutUint16(resp[2:], 0x8183) // NXDOMAIN
		case qtype == 1:
			n := 0
			for _, ip := range a.addrs {
				if n == 64 { // laboratório: no máximo 64 respostas
					break
				}
				n++
				var rr [16]byte
				rr[0], rr[1] = 0xc0, 12
				binary.BigEndian.PutUint16(rr[2:], 1)
				binary.BigEndian.PutUint16(rr[4:], 1)
				binary.BigEndian.PutUint32(rr[6:], a.ttl)
				binary.BigEndian.PutUint16(rr[10:], 4)
				b := ip.As4()
				copy(rr[12:], b[:])
				resp = append(resp, rr[:]...)
			}
			binary.BigEndian.PutUint16(resp[6:], count[n])
		}
		_, _ = pc.WriteTo(resp, from) // laboratório: resposta perdida, o fence pergunta de novo
	}
}
