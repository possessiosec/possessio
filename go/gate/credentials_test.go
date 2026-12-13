// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"testing"
	"time"
)

func TestAuthorizationInputStates(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want credentialState
	}{
		{"missing", nil, credentialAbsent},
		{"single opaque bearer", []string{"Bearer opaque-token"}, credentialSingle},
		{"single legacy basic", []string{"Basic dGVzdDp0ZXN0"}, credentialSingle},
		{"unreadable", []string{"Bearer"}, credentialInvalid},
		{"repeated", []string{"Bearer one", "Bearer two"}, credentialInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := readAuthorization(tc.in); got.state != tc.want {
				t.Fatalf("state=%v, want %v", got.state, tc.want)
			}
		})
	}
}

func TestGateRejectsMalformedCredentialBeforeAnyModeCanForward(t *testing.T) {
	now := time.Now()
	for _, mode := range []string{"enforce", "monitor", "off"} {
		t.Run(mode, func(t *testing.T) {
			g := &Gate{clock: func() time.Time { return now }}
			g.cfg.Store(&Config{defaultRoute: &Route{ID: "fixture", Match: "/**", Require: "dpop",
				Mode: mode, ExpiresAt: now.Add(time.Hour)}})
			for _, tc := range []struct{ name, value, reason string }{
				{"authorization", "Bearer", "token.SCHEME"},
				{"dpop", "", "proof.MALFORMED"},
			} {
				d := g.Check(&CheckRequest{Method: "GET", RawPath: "/test", Headers: map[string][]string{tc.name: {tc.value}}})
				if d.Forward || d.Status != 401 || d.Mode != mode || d.Reason != tc.reason {
					t.Fatalf("mode=%s %s: %+v", mode, tc.name, d)
				}
			}
		})
	}
}
