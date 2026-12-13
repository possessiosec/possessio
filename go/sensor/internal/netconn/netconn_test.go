// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package netconn

import (
	"strings"
	"testing"
)

const tcp4 = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0F02000A:0050 0500000A:D431 01 00000000:00000000 00:00000000 00000000    33        0 2 1 0000000000000000 20 4 30 10 -1
   2: 0100007F:0050 0100007F:9C40 01 00000000:00000000 00:00000000 00000000    33        0 3 1 0000000000000000 20 4 30 10 -1
`

const tcp6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000F02000A:01BB 0000000000000000FFFF0000090000C0:C350 01 00000000:00000000 00:00000000 00000000    33        0 2 1 0000000000000000 20 4 30 10 -1
   2: B80D01200000000000000000010000000:01BB B80D0120000000000000000002000000:C351 01 00000000:00000000 00:00000000 00000000    33        0 2 1 0000000000000000 20 4 30 10 -1
`

func TestParseProcNetTCP4(t *testing.T) {
	cs, err := ParseProc(strings.NewReader(tcp4))
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 {
		t.Fatalf("established only, got %d: %+v", len(cs), cs)
	}
	if cs[0].Local.String() != "10.0.2.15:80" || cs[0].Remote.String() != "10.0.0.5:54321" {
		t.Fatalf("got %s %s", cs[0].Local, cs[0].Remote)
	}
	if cs[1].Remote.Addr().String() != "127.0.0.1" {
		t.Fatalf("loopback %s", cs[1].Remote)
	}
}

func TestParseProcNetTCP6AndMapped(t *testing.T) {
	cs, err := ParseProc(strings.NewReader(tcp6))
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 {
		t.Fatalf("got %+v", cs)
	}
	if cs[0].Remote.String() != "192.0.0.9:50000" || cs[0].Local.Port() != 443 {
		t.Fatalf("mapped address must be unmapped: %s %s", cs[0].Local, cs[0].Remote)
	}
}

func TestMalformedLinesSkipped(t *testing.T) {
	cs, err := ParseProc(strings.NewReader("header\n garbage line here\n"))
	if err != nil || len(cs) != 0 {
		t.Fatalf("%v %v", cs, err)
	}
}

// Listening sockets tell inbound connections from outbound ones (the map of
// flows in the console).
func TestParseListen(t *testing.T) {
	ports, err := ParseListen(strings.NewReader(tcp4))
	if err != nil || len(ports) != 1 || !ports[80] {
		t.Fatalf("%v %v", ports, err)
	}
	ports, _ = ParseListen(strings.NewReader(tcp6))
	if !ports[443] {
		t.Fatalf("tcp6 %v", ports)
	}
}

// TestParseProcKeepsOwnerAndInode: the uid and the socket inode of each line
// travel with the connection, so a root reader can name the executable that
// opened it (BK-N200) and an unprivileged one at least the account.
func TestParseProcKeepsOwnerAndInode(t *testing.T) {
	cs, err := ParseProc(strings.NewReader(tcp4))
	if err != nil {
		t.Fatal(err)
	}
	if cs[0].UID != 33 || cs[0].Inode != 2 || cs[1].Inode != 3 {
		t.Fatalf("uid/inode: %+v", cs)
	}
}
