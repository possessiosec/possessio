// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"os"
	"strings"
	"testing"
	"time"
)

// RY-T07 (ST-774; BK-RY21, BK-RY23): o block só liga com observação da mesma aplicação, com passagem, longa e recente o bastante.
func TestReadyForBlock(t *testing.T) {
	id := Identity{audience, issuer, origin}
	now := time.Unix(1_800_000_000, 0)
	good := Record{Identity: id, Since: now.Add(-48 * time.Hour), Last: now.Add(-time.Hour), Passed: 10,
		WouldRefuse: map[string]int64{"MISSING": 3}}
	if sum, err := ReadyForBlock(good, id, now, 24*time.Hour); err != nil || !strings.Contains(sum, "MISSING=3") {
		t.Fatalf("observação boa: %q %v", sum, err)
	}
	for name, mut := range map[string]func(*Record){
		"outra aplicação": func(r *Record) { r.Audience = "outra" },
		"outra origem":    func(r *Record) { r.Origin = "https://x.example.com" },
		"nada passou":     func(r *Record) { r.Passed = 0 },
		"curta":           func(r *Record) { r.Since = now.Add(-time.Hour) },
		"velha":           func(r *Record) { r.Last = now.Add(-31 * 24 * time.Hour) },
	} {
		r := good
		mut(&r)
		if _, err := ReadyForBlock(r, id, now, 24*time.Hour); err == nil {
			t.Fatalf("%s: aceita", name)
		}
	}
}

func TestRecordRoundTripAndStrictParse(t *testing.T) {
	id := Identity{audience, issuer, origin}
	now := time.Unix(1_800_000_000, 0).UTC()
	path := t.TempDir() + "/obs.json"
	o, reset, err := OpenObservation(path, id, now)
	if err != nil || reset {
		t.Fatalf("abrir: %v %v", reset, err)
	}
	o.Pass(now.Add(time.Minute))
	o.Refuse("JTI", now.Add(2*time.Minute))
	if err := o.Flush(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("permissão %v %v", st.Mode().Perm(), err)
	}
	got, err := ReadRecord(path)
	if err != nil || got.Passed != 1 || got.WouldRefuse["JTI"] != 1 || !got.Since.Equal(now) || !got.Last.Equal(now.Add(time.Minute)) {
		t.Fatalf("lido: %+v %v", got, err)
	}
	// Reaberto pela mesma aplicação, continua; por outra, recomeça.
	o2, reset, err := OpenObservation(path, id, now.Add(time.Hour))
	if err != nil || reset || o2.Snapshot().Passed != 1 {
		t.Fatalf("reabrir: %v %v", reset, err)
	}
	o3, reset, err := OpenObservation(path, Identity{"outra", issuer, origin}, now.Add(time.Hour))
	if err != nil || !reset || o3.Snapshot().Passed != 0 {
		t.Fatalf("outra aplicação: %v %v", reset, err)
	}
	for name, doc := range map[string]string{
		"campo a mais":   `{"version":1,"audience":"a","issuer":"i","origin":"o","since":"2027-01-15T08:00:00Z","passed":1,"wouldRefuse":{},"x":1}`,
		"duplicado":      `{"version":1,"version":1,"audience":"a","issuer":"i","origin":"o","since":"2027-01-15T08:00:00Z","passed":1,"wouldRefuse":{}}`,
		"contagem texto": `{"version":1,"audience":"a","issuer":"i","origin":"o","since":"2027-01-15T08:00:00Z","passed":"1","wouldRefuse":{}}`,
		"versão 2":       `{"version":2,"audience":"a","issuer":"i","origin":"o","since":"2027-01-15T08:00:00Z","passed":1,"wouldRefuse":{}}`,
		"since inválido": `{"version":1,"audience":"a","issuer":"i","origin":"o","since":"ontem","passed":1,"wouldRefuse":{}}`,
		"negativo":       `{"version":1,"audience":"a","issuer":"i","origin":"o","since":"2027-01-15T08:00:00Z","passed":1,"wouldRefuse":{"JTI":-1}}`,
	} {
		if _, err := ParseRecord([]byte(doc)); err == nil {
			t.Fatalf("%s: aceito", name)
		}
	}
}
