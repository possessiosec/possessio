// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"testing"

	"possessiosec.com/possessio/go/server"
)

// RY-T09 (ST-772): o gate prende a marca à query crua e ao corpo que viu inteiro (BK-RY10, BK-RY11).
func TestContextBindsQueryAndBody(t *testing.T) {
	mods := map[string]bool{"dbsc": true}
	g := behaviorGate(t, dbscRoute, mods, Options{Modules: []ProofModule{moduleFunc{r: Passed()}}})
	empty := server.BindingDigest(nil)
	cases := []struct {
		name     string
		req      CheckRequest
		bh, hq   string
		bhAbsent bool
	}{
		{"GET sem corpo", CheckRequest{Method: "GET", RawPath: "/app/home"}, empty, empty, false},
		{"query crua", CheckRequest{Method: "GET", RawPath: "/app/home?a=1&b=%C3%A7"}, empty, server.BindingDigest([]byte("a=1&b=%C3%A7")), false},
		{"content-length 0", CheckRequest{Method: "POST", RawPath: "/app/home", Headers: map[string][]string{"content-length": {"0"}}}, empty, empty, false},
		{"corpo visto inteiro", CheckRequest{Method: "POST", RawPath: "/app/home", Body: []byte("v=10"), BodySeen: true,
			Headers: map[string][]string{"content-length": {"4"}}}, server.BindingDigest([]byte("v=10")), empty, false},
		{"corpo visto pela metade", CheckRequest{Method: "POST", RawPath: "/app/home", Body: []byte("v=1"), BodySeen: false,
			Headers: map[string][]string{"content-length": {"70000"}}}, "", empty, true},
		{"corpo declarado e não enviado ao gate", CheckRequest{Method: "POST", RawPath: "/app/home",
			Headers: map[string][]string{"content-length": {"4"}}}, "", empty, true},
		{"chunked sem corpo visto", CheckRequest{Method: "POST", RawPath: "/app/home",
			Headers: map[string][]string{"transfer-encoding": {"chunked"}}}, "", empty, true},
	}
	for _, c := range cases {
		req := c.req
		req.RequestID = "r"
		d := g.Check(&req)
		if !d.Forward || d.Set["possessio-context"] == "" {
			t.Fatalf("%s: %+v", c.name, d)
		}
		cl := claimsOf(t, d.Set["possessio-context"])
		if hq, _ := cl["hq"].(string); hq != c.hq {
			t.Fatalf("%s: hq %q, queria %q", c.name, hq, c.hq)
		}
		bh, has := cl["bh"].(string)
		if c.bhAbsent && has {
			t.Fatalf("%s: bh %q sem ter visto o corpo inteiro", c.name, bh)
		}
		if !c.bhAbsent && bh != c.bh {
			t.Fatalf("%s: bh %q, queria %q", c.name, bh, c.bh)
		}
	}
}
