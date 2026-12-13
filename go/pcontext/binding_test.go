// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pcontext

import (
	"errors"
	"testing"

	"possessiosec.com/possessio/go/server"
)

func reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

// RY-T08 (ST-772): bh e hq prendem a marca à query e ao corpo que chegaram.
func TestCheckBinding(t *testing.T) {
	c := map[string]any{"hq": server.BindingDigest([]byte("a=1&b=%C3%A7")), "bh": server.BindingDigest([]byte(`{"v":10}`))}
	if err := CheckBinding(c, "a=1&b=%C3%A7", []byte(`{"v":10}`), true); err != nil {
		t.Fatal(err)
	}
	empty := map[string]any{"hq": server.BindingDigest(nil), "bh": server.BindingDigest(nil)}
	if err := CheckBinding(empty, "", nil, true); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		claims   map[string]any
		query    string
		body     string
		complete bool
		want     string
	}{
		"query trocada":      {c, "a=2&b=%C3%A7", `{"v":10}`, true, "HQ"},
		"query decodificada": {c, "a=1&b=ç", `{"v":10}`, true, "HQ"},
		"corpo trocado":      {c, "a=1&b=%C3%A7", `{"v":99}`, true, "BH"},
		"corpo incompleto":   {c, "a=1&b=%C3%A7", `{"v":10}`, false, "BH"},
		"sem hq":             {map[string]any{"bh": c["bh"]}, "a=1&b=%C3%A7", `{"v":10}`, true, "HQ"},
		"sem bh":             {map[string]any{"hq": c["hq"]}, "a=1&b=%C3%A7", `{"v":10}`, true, "BH"},
		"hq não texto":       {map[string]any{"hq": int64(1), "bh": c["bh"]}, "a=1&b=%C3%A7", `{"v":10}`, true, "HQ"},
	} {
		if got := reason(CheckBinding(tc.claims, tc.query, []byte(tc.body), tc.complete)); got != tc.want {
			t.Fatalf("%s: %q, queria %q", name, got, tc.want)
		}
	}
}
