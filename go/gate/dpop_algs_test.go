// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"strings"
	"testing"
	"time"
)

// S-0064 (BK-CA03): dpop.algs é a lista do operador. Lista vazia, repetida, com nome desconhecido ou com valor
// que não é texto recusa a carga inteira (config.DPOP_ALGS); sem o membro, vale ES384 e ES256.
func TestConfigDPoPAlgs(t *testing.T) {
	base := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"defaultOrigin":"https://api.example.com","routes":[]%s}`
	now := time.Unix(1_800_000_000, 0)
	cfg, err := ParseConfig(strings.Replace(base, "%s", "", 1), now, nil)
	if err != nil || cfg.ProofAlgs != nil || cfg.wwwProof() != `DPoP error="invalid_dpop_proof", algs="ES384 ES256"` {
		t.Fatalf("sem dpop.algs: %v %v %s", err, cfg.ProofAlgs, cfg.wwwProof())
	}
	cfg, err = ParseConfig(strings.Replace(base, "%s", `,"dpop":{"algs":["ES384","ML-DSA-65"]}`, 1), now, nil)
	if err != nil || strings.Join(cfg.ProofAlgs, " ") != "ES384 ML-DSA-65" || cfg.wwwInvalidAccess() != `DPoP error="invalid_token", algs="ES384 ML-DSA-65"` {
		t.Fatalf("com dpop.algs: %v %v", err, cfg.ProofAlgs)
	}
	for _, bad := range []string{`[]`, `["ES512"]`, `["ES256","ES256"]`, `[1]`, `"ES384"`, `["none"]`} {
		_, err := ParseConfig(strings.Replace(base, "%s", `,"dpop":{"algs":`+bad+`}`, 1), now, nil)
		if err == nil || !strings.Contains(err.Error(), "DPOP_ALGS") {
			t.Errorf("dpop.algs %s: %v, esperado DPOP_ALGS", bad, err)
		}
	}
}
