// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Achado da terceira revisão independente.
package cpsync

import (
	"context"
	"testing"
	"time"
)

// F-P1 e R4-P1: o bundle gravado é reconferido no início com a regra de hoje. Um bundle de uma assinatura que hoje
// seria afrouxamento ou indeterminado não volta a valer (afrouxar sempre pede as duas assinaturas, decisão do
// mantenedor de 2026-12-07), mas o gate também não volta calado à configuração local: as revogações e a postura
// paranoia gravadas seguem, as rotas em enforce recusam como em política vencida e sai alarme, até chegar bundle que passe.
func TestRestartRestartDropsCRLAndParanoiaOfStoredBundle(t *testing.T) {
	w := newWorld(t)
	routes := []any{
		map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2"},
		map[string]any{"id": "accounts", "match": "/accounts/**", "require": "dpop"},
		map[string]any{"id": "cards", "match": "/cards/**", "require": "dpop+device"}, // sem backend
	}
	p := w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour), routes...)
	x5t := b64u.EncodeToString(make([]byte, 32))
	p["crl"] = map[string]any{"revoked": []any{x5t}}
	p["policy"].(map[string]any)["posture"] = map[string]any{"value": "paranoia", "owner": "soc",
		"reviewBy": w.now.Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	raw := signBundle(t, p, w.f.control) // como a versão anterior gravou: uma assinatura, classificada como aperto
	if err := NewStore(w.dir).Save(raw); err != nil {
		t.Fatal(err)
	}
	crl := NewCRLExtension()
	r, err := NewRunner(RunnerOptions{Floor: w.f.floor, Baseline: w.f.initial, Store: NewStore(w.dir), Fetcher: w.fetch,
		Target: w.target, Sink: w.sink, CRL: crl, Clock: func() time.Time { return w.now }})
	if err != nil {
		t.Fatal(err)
	}
	w.fetch.body, w.fetch.err = raw, nil // o control plane continua servindo o mesmo bundle
	d := r.Tick(context.Background())
	var stored map[string]string
	for _, e := range w.sink.events {
		if e["event"] == "cpsync.stored_refused" {
			stored = e
		}
	}
	if r.Current() != nil || !crl.Revoked(x5t) || !w.target.stale || stored == nil || stored["severity"] != "alarm" ||
		stored["posture_kept"] != "paranoia" || stored["crl_kept"] != "1" {
		t.Errorf("reinício com bundle gravado de uma assinatura: aplicado=%v CRL mantida=%v stale=%v evento=%v (tick=%s %s)",
			r.Current() != nil, crl.Revoked(x5t), w.target.stale, stored, d.Kind, d.Reason)
	}
}
