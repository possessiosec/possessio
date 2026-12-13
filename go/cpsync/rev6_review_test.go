// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Achados da sexta revisão independente: cada teste falha enquanto o achado existir.
package cpsync

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// R6-P1: apply grava a âncora (anchor.json) ANTES do bundle (bundle.json). Uma queda entre as duas gravações (ou um
// Save que falha, só logado) deixa anchor=v2 (duas assinaturas) e bundle.json=v1. No reinício v1 é conferido contra a
// âncora v2 (bundle.ROLLBACK) e o gate entra em hold com o estado da âncora (versão 2, digest de v2). O control plane
// continua servindo v2, válido e com as duas assinaturas: Tick devolve KindUnchanged, que não desfaz o hold. As rotas
// enforce ficam em 503 até o control plane publicar uma versão nova: sequência legítima trava o gate.
func TestRev6CrashBetweenAnchorAndBundleLocksGate(t *testing.T) {
	w := newWorld(t)
	r := w.runner(t)
	v1 := signBundle(t, w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control)
	w.fetch.body, w.fetch.err = v1, nil
	if d := r.Tick(context.Background()); d.Kind != KindApply {
		t.Fatalf("pré-condição v1: %s %s", d.Kind, d.Reason)
	}
	v2 := signBundle(t, w.f.payload(2, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control, w.f.local)
	w.fetch.body = v2
	if d := r.Tick(context.Background()); d.Kind != KindApply {
		t.Fatalf("pré-condição v2: %s %s", d.Kind, d.Reason)
	}
	// queda depois de SaveAnchor(v2) e antes de Save(v2): bundle.json ainda é v1
	if err := NewStore(w.dir).Save(v1); err != nil {
		t.Fatal(err)
	}
	w.target.stale = false
	r2 := w.runner(t)
	w.fetch.body = v2 // o control plane segue em v2
	d := r2.Tick(context.Background())
	if w.target.stale || r2.Current() == nil {
		t.Errorf("FINDING: depois da queda entre âncora e bundle, v2 (duas assinaturas) servido de novo é %s e o gate fica em hold (stale=%v, current=%v)",
			d.Kind, w.target.stale, r2.Current() != nil)
	}
}

// R6-P2: bundle.json ausente com anchor.json presente: hold com o estado da âncora. O control plane serve a própria
// âncora (mesma versão e digest, duas assinaturas): Tick devolve KindUnchanged e o hold nunca sai.
func TestRev6HeldGateNeverReleasedByUnchangedBundle(t *testing.T) {
	w := newWorld(t)
	r := w.runner(t)
	v3 := signBundle(t, w.f.payload(3, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control, w.f.local)
	w.fetch.body, w.fetch.err = v3, nil
	if d := r.Tick(context.Background()); d.Kind != KindApply {
		t.Fatalf("pré-condição v3: %s %s", d.Kind, d.Reason)
	}
	if err := os.Remove(filepath.Join(w.dir, "bundle.json")); err != nil {
		t.Fatal(err)
	}
	w.target.stale = false
	r2 := w.runner(t)
	if !w.target.stale {
		t.Fatalf("pré-condição: sem hold")
	}
	for i := 0; i < 3; i++ {
		w.now = w.now.Add(time.Minute)
		r2.Tick(context.Background())
	}
	if w.target.stale {
		t.Errorf("FINDING: v3 com as duas assinaturas, servido pelo control plane, não desfaz o hold (Unchanged): rotas enforce seguem em 503")
	}
}

// R6-P3: a referência do hold é a âncora mais o que o bundle gravado aperta em versão, paranoia e revogações; o que
// ele apertou nas ROTAS some. v1 (duas assinaturas) põe accounts em "off"; v2 (uma assinatura) volta accounts a
// enforce e é aplicado. No reinício v2 é recusado por um motivo que não é afrouxamento (aqui o relógio voltou duas
// horas: bundle.NOT_YET_VALID) e o gate entra em hold com as rotas de v1. Um v3 com UMA assinatura que põe accounts
// em "off" de novo é aplicado: em relação à política que valia antes do reinício (v2), é afrouxamento com uma só
// assinatura. Sem o reinício o mesmo v3 é recusado (floor.SECOND_SIGNATURE).
func TestRev6HoldReferenceForgetsStoredRouteTightening(t *testing.T) {
	w := newWorld(t)
	base := w.now
	off := []any{
		map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2"},
		map[string]any{"id": "accounts", "match": "/accounts/**", "require": "dpop", "mode": "off", "owner": "ops",
			"setAt": base.Add(-6 * time.Hour).UTC().Format(time.RFC3339), "expiresAt": base.Add(29 * 24 * time.Hour).UTC().Format(time.RFC3339)},
	}
	r := w.runner(t)
	w.fetch.body, w.fetch.err = signBundle(t, w.f.payload(1, base.Add(-5*time.Hour), base.Add(24*time.Hour), off...), w.f.control, w.f.local), nil
	if d := r.Tick(context.Background()); d.Kind != KindApply || !d.Loosening {
		t.Fatalf("pré-condição v1: %s %s", d.Kind, d.Reason)
	}
	w.fetch.body = signBundle(t, w.f.payload(2, base.Add(-time.Hour), base.Add(24*time.Hour)), w.f.control)
	if d := r.Tick(context.Background()); d.Kind != KindApply || d.Loosening {
		t.Fatalf("pré-condição v2 (aperta): %s %s %v", d.Kind, d.Reason, d.Loosened)
	}
	v3 := signBundle(t, w.f.payload(3, base.Add(-3*time.Hour), base.Add(24*time.Hour), off...), w.f.control)
	if d := Verify(v3, r.Current().State(), w.f.floor, base); d.Kind != KindRefuse {
		t.Fatalf("pré-condição: sem reinício v3 deveria ser recusado: %s", d.Kind)
	}
	w.now = base.Add(-2 * time.Hour) // relógio voltou no reinício
	w.target.stale = false
	r2 := w.runner(t)
	if !w.target.stale {
		t.Fatalf("pré-condição: v2 gravado deveria ir a hold")
	}
	w.fetch.body = v3
	if d := r2.Tick(context.Background()); d.Kind == KindApply {
		t.Errorf("FINDING: depois do reinício em hold, v3 com UMA assinatura recoloca accounts em off (v2 valia com enforce): %s loosened=%v",
			d.Kind, d.Loosened)
	}
}
