// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flows

import (
	"net/netip"
	"testing"

	"possessio/sensor/internal/netconn"
)

func c(local, remote string) netconn.Conn {
	return netconn.Conn{Local: netip.MustParseAddrPort(local), Remote: netip.MustParseAddrPort(remote)}
}

// Connections become flows by direction, peer and service port; loopback is
// left out; nothing is invented when the direction cannot be told.
func TestAggregate(t *testing.T) {
	conns := []netconn.Conn{
		c("10.0.2.15:80", "10.0.0.5:40001"), c("10.0.2.15:80", "10.0.0.5:40002"), // gate -> web, twice
		c("10.0.2.15:80", "10.0.0.6:40003"),
		c("10.0.2.15:51000", "10.0.3.9:3306"), // web -> database
		c("127.0.0.1:80", "127.0.0.1:41000"),  // loopback, out
	}
	fs := Aggregate(conns, map[uint16]bool{80: true}, 10)
	if len(fs) != 3 {
		t.Fatalf("%+v", fs)
	}
	if fs[0] != (Flow{Dir: In, Local: "10.0.2.15", Peer: "10.0.0.5", Port: 80, Proto: "tcp", Count: 2}) {
		t.Fatalf("first %+v", fs[0])
	}
	var out *Flow
	for i := range fs {
		if fs[i].Dir == Out {
			out = &fs[i]
		}
	}
	if out == nil || out.Peer != "10.0.3.9" || out.Port != 3306 || out.Local != "10.0.2.15" {
		t.Fatalf("outbound %+v", fs)
	}
	unk := Aggregate(conns[:1], nil, 10)
	if unk[0].Dir != Unknown || unk[0].Port != 0 {
		t.Fatalf("no listen info: %+v", unk)
	}
	if n := len(Aggregate(conns, map[uint16]bool{80: true}, 2)); n != 2 {
		t.Fatalf("cap %d", n)
	}
}
