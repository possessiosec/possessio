// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import "testing"

type discard struct{}

func (discard) Printf(string, ...any) {}

// BenchmarkInspectCleanGET is the CPU cost of one allowed request without the network hop (S-0021 §6).
func BenchmarkInspectCleanGET(b *testing.B) {
	in, err := NewInspector(Default(ModeEnforce), discard{})
	if err != nil {
		b.Fatal(err)
	}
	r := get("/v1/accounts/1", [2]string{"authorization", "DPoP " + jws}, [2]string{"dpop", jws})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if in.Inspect(r).Block {
			b.Fatal("blocked")
		}
	}
}

func BenchmarkInspectJSONBody(b *testing.B) {
	in, err := NewInspector(Default(ModeEnforce), discard{})
	if err != nil {
		b.Fatal(err)
	}
	r := post("/v1/transfers", "application/json", `{"amount":"10.00","to":"12345","memo":"aluguel de novembro"}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if in.Inspect(r).Block {
			b.Fatal("blocked")
		}
	}
}
