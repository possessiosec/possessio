// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import "testing"

// A legacy application that declares only PATCH beyond the CRS default must not implicitly receive the broader REST
// preset: rule 911100 keeps blocking PUT and DELETE.
func TestNarrowRESTMethodPolicy(t *testing.T) {
	cfg := Default(ModeEnforce)
	cfg.AllowedMethods = []string{"GET", "HEAD", "POST", "OPTIONS", "PATCH"}
	configured, err := NewInspector(cfg, &logSink{})
	if err != nil {
		t.Fatal(err)
	}
	defaults, _ := newInspector(t, ModeEnforce)

	for _, tc := range []struct {
		method       string
		defaultBlock bool
		narrowBlock  bool
	}{
		{"POST", false, false},
		{"PATCH", true, false},
		{"PUT", true, true},
		{"DELETE", true, true},
	} {
		t.Run(tc.method, func(t *testing.T) {
			r := withMethod(post("/api/items/9", "application/json", `{"quantity":2}`), tc.method)
			if got := defaults.Inspect(r).Block; got != tc.defaultBlock {
				t.Errorf("default policy: block = %t, want %t", got, tc.defaultBlock)
			}
			if got := configured.Inspect(r).Block; got != tc.narrowBlock {
				t.Errorf("narrow REST policy: block = %t, want %t", got, tc.narrowBlock)
			}
		})
	}
}
