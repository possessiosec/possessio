// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Achados da quarta revisão independente: cada teste falha se o achado voltar.
package cpsync

import (
	"context"
	"strings"
	"testing"
	"time"
)

// R4-P1: um bundle gravado que afrouxa (rota accounts em "off") com UMA assinatura (o que a versão anterior aceitava
// em paranoia, ST-382) volta a valer depois do reinício: a regra nova "afrouxar pede sempre duas assinaturas" não
// vale no reinício, e o estado mais frouxo que a configuração local fica aplicado (só com alarme). O mesmo bundle
// servido pelo control plane é "inalterado" e nunca é reavaliado.
func TestRev4RestartReappliesOneSignatureLoosening(t *testing.T) {
	w := newWorld(t)
	routes := []any{
		map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2"},
		map[string]any{"id": "accounts", "match": "/accounts/**", "require": "dpop", "mode": "off", "owner": "atacante",
			"setAt": w.now.Add(-time.Hour).UTC().Format(time.RFC3339), "expiresAt": w.now.Add(29 * 24 * time.Hour).UTC().Format(time.RFC3339)},
	}
	p := w.f.payload(2, w.now.Add(-time.Hour), w.now.Add(24*time.Hour), routes...)
	p["policy"].(map[string]any)["posture"] = map[string]any{"value": "paranoia", "owner": "soc",
		"reviewBy": w.now.Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	raw := signBundle(t, p, w.f.control) // só a chave de controle
	// Antes do reinício, a regra de hoje recusa o mesmo bundle contra o estado inicial:
	if d := Verify(raw, w.f.initial, w.f.floor, w.now); d.Kind != KindRefuse {
		t.Fatalf("pré-condição: Verify aceitou %s", d.Kind)
	}
	if err := NewStore(w.dir).Save(raw); err != nil {
		t.Fatal(err)
	}
	r := w.runner(t)
	w.fetch.body, w.fetch.err = raw, nil
	d := r.Tick(context.Background())
	if cur := r.Current(); cur != nil && cur.Version == 2 {
		t.Errorf("FINDING: afrouxamento com uma assinatura (accounts -> off) vale depois do reinício: aplicado=%v tick=%s eventos=%v",
			w.target.applied, d.Kind, w.sink.kinds())
	}
}

// R4-P2: bundle gravado recusado no reinício por outro motivo (rotação da chave do segundo signatário no piso local)
// devolve o gate à configuração local, mais frouxa: perde a CRL e a paranoia, a política não fica vencida (não falha
// fechado) e o único sinal é cpsync.stored_refused, sem severidade de alarme.
func TestRev4RestartFallsBackToLooserBaselineQuietly(t *testing.T) {
	w := newWorld(t)
	p := w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour))
	x5t := b64u.EncodeToString(make([]byte, 32))
	p["crl"] = map[string]any{"revoked": []any{x5t}}
	p["policy"].(map[string]any)["posture"] = map[string]any{"value": "paranoia", "owner": "soc",
		"reviewBy": w.now.Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	raw := signBundle(t, p, w.f.control, w.f.local)
	if err := NewStore(w.dir).Save(raw); err != nil {
		t.Fatal(err)
	}
	// o operador troca a chave do segundo signatário (rotação normal da chave local)
	cf := loadContract(t)
	fm := map[string]any{"roots": cf.floor["roots"], "secondSigners": []any{pubJWK(newKey(t))}}
	fl, err := FloorFromJSON(fm, "acme")
	if err != nil {
		t.Fatal(err)
	}
	crl := NewCRLExtension()
	r, err := NewRunner(RunnerOptions{Floor: fl, Baseline: w.f.initial, Store: NewStore(w.dir), Fetcher: w.fetch,
		Target: w.target, Sink: w.sink, CRL: crl, Clock: func() time.Time { return w.now }})
	if err != nil {
		t.Fatal(err)
	}
	alarm := false
	for _, e := range w.sink.events {
		alarm = alarm || e["severity"] == "alarm"
	}
	t.Logf("eventos=%v current=%v stale=%v revoked=%v", w.sink.events, r.Current() != nil, w.target.stale, crl.Revoked(x5t))
	if r.Current() == nil && !crl.Revoked(x5t) && !w.target.stale && !alarm {
		t.Errorf("FINDING: reinício voltou à configuração local (sem CRL, sem paranoia), sem falhar fechado e sem alarme: %v",
			strings.Join(w.sink.kinds(), ","))
	}
}

// Depois do reinício com bundle gravado recusado, o primeiro bundle válido do control plane desfaz a recusa fechada.
func TestRestartHoldClearsWithValidBundle(t *testing.T) {
	w := newWorld(t)
	p := w.f.payload(2, w.now.Add(-time.Hour), w.now.Add(24*time.Hour),
		map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2"},
		map[string]any{"id": "accounts", "match": "/accounts/**", "require": "dpop", "mode": "off", "owner": "atacante",
			"setAt": w.now.Add(-time.Hour).UTC().Format(time.RFC3339), "expiresAt": w.now.Add(29 * 24 * time.Hour).UTC().Format(time.RFC3339)})
	if err := NewStore(w.dir).Save(signBundle(t, p, w.f.control)); err != nil {
		t.Fatal(err)
	}
	r := w.runner(t)
	if !w.target.stale || r.Current() != nil {
		t.Fatalf("reinício: stale=%v aplicado=%v", w.target.stale, r.Current() != nil)
	}
	w.fetch.body, w.fetch.err = signBundle(t, w.f.payload(3, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control), nil
	if d := r.Tick(context.Background()); d.Kind != KindApply || w.target.stale || r.Current() == nil || r.Current().Version != 3 {
		t.Errorf("bundle válido não desfez a recusa: tick=%s %s stale=%v", d.Kind, d.Reason, w.target.stale)
	}
}
