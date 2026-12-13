// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package flows aggregates the host's established TCP connections into the
// flows the console draws on its map: direction, peer address, service port
// and how many connections. Read only, from netconn; loopback is left out.
package flows

import (
	"net/netip"
	"sort"

	"possessio/sensor/internal/netconn"
)

// Directions.
const (
	In      = "in"      // a peer connected to a listening port of this host
	Out     = "out"     // this host connected to a peer's port
	Unknown = "unknown" // the listening ports could not be read
)

// Flow is one aggregated edge.
type Flow struct {
	Dir   string `json:"dir"`
	Local string `json:"local"` // this host's address on the flow
	Peer  string `json:"peer"`
	Port  uint16 `json:"port"` // the service port: local for in, remote for out; 0 when unknown
	Proto string `json:"proto"`
	Count int    `json:"count"`
}

// Aggregate groups conns; listen is the set of local listening ports (nil
// when unknown). At most max flows, the busiest first.
func Aggregate(conns []netconn.Conn, listen map[uint16]bool, max int) []Flow {
	type key struct {
		dir, local, peer string
		port             uint16
	}
	m := map[key]int{}
	for _, c := range conns {
		if c.Remote.Addr().IsLoopback() || c.Local.Addr().IsLoopback() {
			continue
		}
		k := key{local: addr(c.Local.Addr()), peer: addr(c.Remote.Addr())}
		switch {
		case listen == nil:
			k.dir = Unknown
		case listen[c.Local.Port()]:
			k.dir, k.port = In, c.Local.Port()
		default:
			k.dir, k.port = Out, c.Remote.Port()
		}
		m[k]++
	}
	out := make([]Flow, 0, len(m))
	for k, n := range m {
		out = append(out, Flow{Dir: k.dir, Local: k.local, Peer: k.peer, Port: k.port, Proto: "tcp", Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].Peer != out[j].Peer {
			return out[i].Peer < out[j].Peer
		}
		return out[i].Port < out[j].Port
	})
	if len(out) > max {
		out = out[:max]
	}
	return out
}

func addr(a netip.Addr) string { return a.Unmap().String() }
