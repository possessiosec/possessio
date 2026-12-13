// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"testing"

	"possessiosec.com/possessio/go/server"
)

// S-0029, BK-L7-13: the per-device bucket after the gate is keyed only by what the gate validated: the registered
// device, else the DPoP key of a verified proof, else a checked certificate. Nothing unverified becomes a key.
func TestRateKeyUsesOnlyValidatedIdentity(t *testing.T) {
	x5t := "cert-hash"
	for name, c := range map[string]struct {
		e    eval
		want string
	}{
		"registered device wins": {eval{device: &server.DeviceRecord{DeviceID: "dev-1"}, proof: &server.ValidatedProof{JKT: "jkt-1"},
			x5t: &x5t, certChecked: true}, "device:dev-1"},
		"verified proof":       {eval{proof: &server.ValidatedProof{JKT: "jkt-1"}}, "jkt:jkt-1"},
		"checked certificate":  {eval{x5t: &x5t, certChecked: true}, "x5t:cert-hash"},
		"unchecked cert":       {eval{x5t: &x5t}, ""},
		"cert with a failure":  {eval{x5t: &x5t, certChecked: true, failure: "binding.MISMATCH"}, ""},
		"proof with a failure": {eval{proof: &server.ValidatedProof{JKT: "jkt-1"}, failure: "proof.INVALID"}, ""},
		"unverified cnf only":  {eval{unverifiedCnf: map[string]any{"jkt": "victim"}}, ""},
		"nothing":              {eval{}, ""},
	} {
		if got := c.e.rateKey(); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}
