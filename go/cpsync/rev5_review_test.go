// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Achados da quinta revisão independente: cada teste falha enquanto o achado existir.
package cpsync

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// R5-P1: com o bundle gravado recusado no reinício (hold), o estado do executor fica no Baseline (versão 0, sem
// paranoia, sem CRL), embora o gate continue com a paranoia e as revogações salvas do bundle gravado. O próximo
// bundle do control plane é verificado contra o Baseline: uma assinatura só (control) e versão MENOR que a gravada
// tira a paranoia, devolve o acesso aos certificados revogados e desfaz o rollback-protection. Afrouxa com uma
// assinatura, e o "não sei qual era o estado" vale como "estado local".
func TestRev5HeldRestartAllowsOneSignatureLooseningAndRollback(t *testing.T) {
	w := newWorld(t)
	x5t := b64u.EncodeToString(make([]byte, 32))
	p := w.f.payload(5, w.now.Add(-time.Hour), w.now.Add(24*time.Hour))
	p["crl"] = map[string]any{"revoked": []any{x5t}}
	p["policy"].(map[string]any)["posture"] = map[string]any{"value": "paranoia", "owner": "soc",
		"reviewBy": w.now.Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	if err := NewStore(w.dir).Save(signBundle(t, p, w.f.control, w.f.local)); err != nil {
		t.Fatal(err)
	}
	// rotação da chave local no piso: o bundle gravado v5 é recusado no reinício (hold)
	cf := loadContract(t)
	fl, err := FloorFromJSON(map[string]any{"roots": cf.floor["roots"], "secondSigners": []any{pubJWK(newKey(t))}}, "acme")
	if err != nil {
		t.Fatal(err)
	}
	var postures []string
	crl := NewCRLExtension()
	r, err := NewRunner(RunnerOptions{Floor: fl, Baseline: w.f.initial, Store: NewStore(w.dir), Fetcher: w.fetch,
		Target: w.target, Sink: w.sink, CRL: crl, Clock: func() time.Time { return w.now },
		Posture: func(ps PostureSpec) error { postures = append(postures, postureOf(ps)); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if !crl.Revoked(x5t) || len(postures) != 1 || postures[0] != "paranoia" || !w.target.stale {
		t.Fatalf("pré-condição (hold com CRL e paranoia): revoked=%v postures=%v stale=%v", crl.Revoked(x5t), postures, w.target.stale)
	}
	// v1 (< 5 gravada), sem CRL, sem paranoia, só a assinatura de controle
	w.fetch.body, w.fetch.err = signBundle(t, w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control), nil
	d := r.Tick(context.Background())
	if d.Kind == KindApply {
		t.Errorf("FINDING: em hold, bundle v1 (rollback de v5) com UMA assinatura aplicado: paranoia -> %v, revogado=%v, loosened=%v",
			postures[len(postures)-1], crl.Revoked(x5t), d.Loosened)
	}
}

// R5-P2: bundle.json ausente no reinício (apagado, estado zerado, disco trocado) é tratado como "nunca houve bundle":
// o gate volta calado à configuração local, sem alarme e sem falhar fechado, embora changes.jsonl (no mesmo
// diretório) registre que v5 com paranoia e CRL estava valendo. Em seguida, uma assinatura só tira a paranoia.
func TestRev5MissingStoredBundleIsSilentFallback(t *testing.T) {
	w := newWorld(t)
	x5t := b64u.EncodeToString(make([]byte, 32))
	p := w.f.payload(5, w.now.Add(-time.Hour), w.now.Add(24*time.Hour))
	p["crl"] = map[string]any{"revoked": []any{x5t}}
	p["policy"].(map[string]any)["posture"] = map[string]any{"value": "paranoia", "owner": "soc",
		"reviewBy": w.now.Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	r := w.runner(t)
	w.fetch.body, w.fetch.err = signBundle(t, p, w.f.control, w.f.local), nil
	if d := r.Tick(context.Background()); d.Kind != KindApply {
		t.Fatalf("pré-condição: v5 não aplicado: %s %s", d.Kind, d.Reason)
	}
	if err := os.Remove(filepath.Join(w.dir, "bundle.json")); err != nil {
		t.Fatal(err)
	}
	w.sink.events, w.target.stale = nil, false
	w.fetch.body, w.fetch.err = nil, errors.New("fora do ar")
	r2 := w.runner(t)
	alarm := false
	for _, e := range w.sink.events {
		alarm = alarm || e["severity"] == "alarm"
	}
	w.fetch.body, w.fetch.err = signBundle(t, w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control), nil
	d := r2.Tick(context.Background())
	if !alarm && !w.target.stale && d.Kind == KindApply {
		t.Errorf("FINDING: bundle.json ausente com changes.jsonl registrando v5: sem alarme, sem falhar fechado, e v1 com uma assinatura aplicado (eventos=%v)",
			w.sink.kinds())
	}
}

// R5-P3 (regressão de disponibilidade): v1 afrouxa com as duas assinaturas; v2 só troca a versão (mesma política) e
// vem com UMA assinatura, aceita porque não afrouxa em relação a v1. No reinício o bundle gravado v2 é verificado
// contra o Baseline (não contra v1) e é recusado (floor.SECOND_SIGNATURE): o gate fica em hold, as rotas enforce
// devolvem 503, e o mesmo v2 servido de novo pelo control plane continua recusado. Uma sequência legítima de bundles
// derruba o gate no primeiro reinício até alguém assinar de novo localmente.
func TestRev5RestartRefusesLegitOneSignatureFollowUp(t *testing.T) {
	w := newWorld(t)
	routes := []any{
		map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2"},
		map[string]any{"id": "accounts", "match": "/accounts/**", "require": "dpop", "mode": "monitor", "owner": "ops",
			"setAt": w.now.Add(-time.Hour).UTC().Format(time.RFC3339), "expiresAt": w.now.Add(24 * time.Hour).UTC().Format(time.RFC3339)},
	}
	r := w.runner(t)
	w.fetch.body, w.fetch.err = signBundle(t, w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour), routes...), w.f.control, w.f.local), nil
	if d := r.Tick(context.Background()); d.Kind != KindApply || !d.Loosening {
		t.Fatalf("pré-condição v1: %s %s loosening=%v", d.Kind, d.Reason, d.Loosening)
	}
	v2 := signBundle(t, w.f.payload(2, w.now.Add(-time.Hour), w.now.Add(24*time.Hour), routes...), w.f.control)
	w.fetch.body = v2
	if d := r.Tick(context.Background()); d.Kind != KindApply {
		t.Fatalf("pré-condição v2: %s %s", d.Kind, d.Reason)
	}
	w.target.stale = false
	r2 := w.runner(t)
	w.fetch.body = v2
	d := r2.Tick(context.Background())
	if r2.Current() == nil || w.target.stale {
		t.Errorf("REGRESSION: depois do reinício o v2 legítimo é recusado (%s %s) e o gate fica em hold (stale=%v)", d.Kind, d.Reason, w.target.stale)
	}
}
