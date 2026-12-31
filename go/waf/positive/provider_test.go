// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import "testing"

// PMT-34: the headers Cloudflare adds are the provider's when the edge says Cloudflare is in front, and unknown client
// headers when it does not (BK-PM39, ST-1366).
func TestProviderHeaders(t *testing.T) {
	m := learned(get("/busca?q=mesa"))
	cf := [][2]string{{"cdn-loop", "cloudflare; loops=1"}, {"cf-connecting-ip", "203.0.113.9"}, {"cf-ipcountry", "BR"},
		{"cf-ray", "8a1b2c3d4e5f-GRU"}, {"cf-visitor", `{"scheme":"https"}`}}
	for _, c := range []struct {
		provider string
		extra    [][2]string
		want     string
	}{
		{ProviderCloudflare, nil, ""},
		{"", nil, ReasonHeader + "," + ReasonHeader + "," + ReasonHeader + "," + ReasonHeader + "," + ReasonHeader},
		{"Cloudflare", nil, ReasonHeader + "," + ReasonHeader + "," + ReasonHeader + "," + ReasonHeader + "," + ReasonHeader},
		{ProviderCloudflare, [][2]string{{"cf-made-up", "1"}}, ReasonHeader},
		{ProviderCloudflare, [][2]string{{"x-debug", "1"}}, ReasonHeader},
		{ProviderCloudflare, [][2]string{{"x-real-ip", "10.0.0.1"}}, ReasonHeader},
	} {
		r := get("/busca?q=mesa")
		r.Provider = c.provider
		r.Headers = append(append([][2]string{}, cf...), c.extra...)
		if got := codes(m.Judge(ex.Extract(r))); got != c.want {
			t.Errorf("provider %q, extra %v: %q, want %q", c.provider, c.extra, got, c.want)
		}
	}
	// What the provider adds is not learned as a header of the application.
	r := get("/busca?q=mesa")
	r.Provider, r.Headers = ProviderCloudflare, cf
	if hs := learned(r).Sites["app.example"].Headers; len(hs) != 0 {
		t.Errorf("learned %v", hs)
	}
}
