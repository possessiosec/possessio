// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package envoy

import (
	"testing"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/gate"
)

// S-0029, BK-L7-13: a chave do aparelho validado vai ao Envoy como metadado dinâmico só na passagem.
func TestCheckResponseCarriesTheRateKeyOnlyOnAllow(t *testing.T) {
	allow := Response(core.Apply(gate.Decision{Forward: true, Set: map[string]string{"possessio-context": "jws"}, RateKey: "device:dev-1"}, nil))
	f := allow.GetDynamicMetadata().GetFields()["possessio-device"]
	if f.GetStringValue() != "device:dev-1" {
		t.Fatalf("dynamic metadata: %v", allow.GetDynamicMetadata())
	}
	if none := Response(core.Apply(gate.Decision{Forward: true}, nil)); none.GetDynamicMetadata() != nil {
		t.Fatalf("no key, no metadata: %v", none.GetDynamicMetadata())
	}
	deny := Response(core.Apply(gate.Decision{Forward: false, Status: 401, RateKey: "device:dev-1"}, nil))
	if deny.GetDynamicMetadata().GetFields()["possessio-device"] != nil {
		t.Fatalf("a recusa não leva a chave: %v", deny.GetDynamicMetadata())
	}
}
