// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"testing"

	"possessiosec.com/possessio/go/decoy"
)

// BK-AID01; ST-820: o cabeçalho que o módulo de iscas põe no desvio é o que a zona lê, com os mesmos tipos. Um
// nome ou um tipo trocado de um lado só faria os campos da isca sumirem dos indicadores sem erro nenhum.
func TestDecoyHeaderMatchesTheDecoyModule(t *testing.T) {
	if DecoyHeader != decoy.HeaderDecoy {
		t.Fatalf("zona lê %q, iscas mandam %q", DecoyHeader, decoy.HeaderDecoy)
	}
	kinds := []decoy.Kind{decoy.KindLink, decoy.KindComment, decoy.KindField, decoy.KindCredential}
	if len(kinds) != len(decoyKinds) {
		t.Fatalf("a zona conhece %d tipos, as iscas %d", len(decoyKinds), len(kinds))
	}
	for _, k := range kinds {
		for _, same := range []string{"0", "1"} {
			v := k.String() + ";same=" + same
			if d, ok := ParseDecoy(v); !ok || d.Kind != k.String() || d.Same != (same == "1") {
				t.Fatalf("%q não é lido pela zona", v)
			}
		}
	}
}
