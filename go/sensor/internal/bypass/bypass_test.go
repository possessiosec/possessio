// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package bypass

import (
	"net/netip"
	"testing"
	"time"

	"possessio/sensor/internal/netconn"
)

var t0 = time.Unix(1_800_000_000, 0)

func pol(t *testing.T) Policy {
	p, err := NewPolicy([]uint16{80, 443}, []string{"10.0.0.5/32", "2001:db8::/64"}, []string{"10.9.9.9"}, false)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func conn(local, remote string) netconn.Conn {
	return netconn.Conn{Local: netip.MustParseAddrPort(local), Remote: netip.MustParseAddrPort(remote)}
}

// NT-27 (BK-N100, BK-N101)
func TestNT27Connections(t *testing.T) {
	d := New(pol(t))
	d.CheckConns([]netconn.Conn{
		conn("10.0.2.15:80", "203.0.113.7:40000"),     // bypass
		conn("10.0.2.15:80", "10.0.0.5:40001"),        // gate
		conn("127.0.0.1:80", "127.0.0.1:40002"),       // loopback: bypass by default
		conn("10.0.2.15:22", "203.0.113.7:40003"),     // not an application port
		conn("10.0.2.15:443", "10.9.9.9:40004"),       // monitor
		conn("[2001:db8::10]:443", "[2001:db8::7]:5"), // gate network v6
	}, t0)
	f := d.Take()
	if len(f) != 2 || f[0].Remote != "127.0.0.1" || f[1].Remote != "203.0.113.7" || f[1].Source != SourceConnection || f[1].Port != 80 {
		t.Fatalf("got %+v", f)
	}
	if len(d.Take()) != 0 {
		t.Fatal("take must reset")
	}
}

func TestLoopbackAllowedWhenConfigured(t *testing.T) {
	p, _ := NewPolicy([]uint16{80}, []string{"10.0.0.5/32"}, nil, true)
	d := New(p)
	d.CheckConns([]netconn.Conn{conn("127.0.0.1:80", "127.0.0.1:1")}, t0)
	if len(d.Take()) != 0 {
		t.Fatal("loopback allowed")
	}
}

// NT-28 (BK-N102)
func TestNT28AccessLogs(t *testing.T) {
	d := New(pol(t))
	d.CheckLogLine("/var/log/nginx/access.log", `10.0.0.5 - - [28/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1`, t0)
	d.CheckLogLine("/var/log/nginx/access.log", `198.51.100.4 - - [28/Nov/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 200 1`, t0)
	d.CheckLogLine("/var/log/nginx/access.log", `198.51.100.4 - - [28/Nov/2026:10:00:02 +0000] "GET /x HTTP/1.1" 200 1`, t0.Add(time.Second))
	iis := "C:/inetpub/logs/u_ex261128.log"
	d.CheckLogLine(iis, "#Software: Microsoft Internet Information Services 8.5", t0)
	d.CheckLogLine(iis, "#Fields: date time s-ip cs-method cs-uri-stem s-port c-ip sc-status", t0)
	d.CheckLogLine(iis, "2026-11-28 10:00:00 10.0.2.15 GET / 80 10.0.0.5 200", t0)
	d.CheckLogLine(iis, "2026-11-28 10:00:00 10.0.2.15 GET / 80 192.0.2.44 200", t0)
	d.CheckLogLine("/x.log", "not an address at all", t0)
	f := d.Take()
	if len(f) != 2 {
		t.Fatalf("got %+v", f)
	}
	if f[0].Remote != "192.0.2.44" || f[0].Source != SourceAccessLog || f[1].Remote != "198.51.100.4" || f[1].Count != 2 || !f[1].Last.After(f[1].First) {
		t.Fatalf("got %+v", f)
	}
}

// NT-29 (BK-N103)
func TestNT29Pages(t *testing.T) {
	d := New(pol(t))
	for i := 0; i < 500; i++ {
		a := netip.AddrFrom4([4]byte{198, 51, byte(i / 250), byte(i % 250)})
		d.CheckConns([]netconn.Conn{{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.AddrPortFrom(a, 1)}}, t0)
	}
	pages := Pages(d.Take(), 100)
	if len(pages) != 5 || len(pages[4]) != 100 {
		t.Fatalf("pages %d", len(pages))
	}
}

func TestBadPolicy(t *testing.T) {
	if _, err := NewPolicy([]uint16{80}, []string{"not-a-net"}, nil, false); err == nil {
		t.Fatal("accepted a bad prefix")
	}
	if _, err := NewPolicy(nil, []string{"10.0.0.5/32"}, nil, false); err == nil {
		t.Fatal("accepted no ports")
	}
}
