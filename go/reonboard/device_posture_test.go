// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"errors"
	"testing"
	"time"
)

// BK-O70, BK-O57, BK-R14: com a política legada aprovada (DBSC desligado, aparelho preso só sob ataque), a paranoia
// prende o aparelho e exige DBSC; sair dela com uma assinatura é recusado e o estado continua estrito; com as duas
// assinaturas volta a política legada aprovada.
func TestAttackPostureKeepsDBSCUntilDualSignedClear(t *testing.T) {
	w := loadWorld(t)
	e := w.eng
	dbscOff(t, e)
	policy := e.Policy()
	policy.DeviceLock = LockUnderAttack
	if err := e.SetPolicy(policy, []Signer{control}); err != nil {
		t.Fatal(err)
	}
	if e.locked() || e.strict() {
		t.Fatal("normal posture should retain the explicitly configured legacy policy")
	}
	if err := e.SetPosture(PostureChange{
		Posture: Paranoia, Owner: "lab-operator",
		ReviewBy: e.d.Clock.Now().Add(time.Hour), Signers: []Signer{control},
	}); err != nil {
		t.Fatal(err)
	}
	assertStrict := func() {
		t.Helper()
		if !e.locked() || !e.strict() {
			t.Fatal("attack posture must keep device lock and DBSC required")
		}
	}
	assertStrict()
	if err := e.SetPosture(PostureChange{Posture: Normal, Signers: []Signer{control}}); !errors.Is(err, ErrSecondSignature) {
		t.Fatalf("single signer should not clear attack posture: %v", err)
	}
	assertStrict()
	if err := e.SetPosture(PostureChange{Posture: Normal, Signers: []Signer{control, local}}); err != nil {
		t.Fatal(err)
	}
	if e.Posture().Paranoid() || e.locked() || e.strict() {
		t.Fatal("dual-signed clear should restore the explicitly configured legacy policy")
	}
}
