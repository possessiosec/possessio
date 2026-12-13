// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"crypto/ed25519"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/pqc"
)

// S-0057 (BK-PQ04, BK-PQ07, ST-734): a trilha migra de Ed25519 para a assinatura composta sem quebrar a cadeia, e nunca volta (BK-PQ04).
func TestCheckpointMigratesToCompositeAndRefusesDowngrade(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	pk, err := pqc.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	session := func(s Signer, actor string) {
		tr, err := Open(dir, Options{ID: "t1", Signer: s, CheckpointEvery: 1000, CheckpointInterval: time.Hour,
			MaxSegmentBytes: 1 << 20, Clock: clk.now})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tr.Append("panel.siem_destination_changed", []Field{{"actor", actor}}); err != nil {
			t.Fatal(err)
		}
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
	}
	files := func() []string {
		f, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
		sort.Strings(f)
		return f
	}
	ks := Keys{"k1": pqc.ClassicKey(testKey(1).Public().(ed25519.PublicKey)), "pq1": pk.Public()}
	session(NewEd25519Signer("k1", testKey(1)), "antes")
	if r := VerifyFilesPQ(Genesis("t1"), files(), ks, true); r.BrokenAt == 0 {
		t.Fatal("requireHybrid aceitou checkpoint clássico")
	}
	session(NewCompositeSigner("pq1", pk), "depois")
	if r := VerifyFilesPQ(Genesis("t1"), files(), ks, false); r.BrokenAt != 0 || r.Checkpoints != 2 {
		t.Fatalf("migração clássico→composto: %+v", r)
	}
	// Uma chave composta não confere checkpoint assinado só com Ed25519, mesmo com o mesmo identificador.
	if r := VerifyFilesPQ(Genesis("t1"), files(), Keys{"k1": pk.Public(), "pq1": pk.Public()}, false); r.Err != "checkpoint signature" {
		t.Fatalf("chave composta conferiu assinatura clássica: %+v", r)
	}
	// Quem tem a chave Ed25519 antiga (ou a quebrou) não consegue voltar a trilha para o clássico.
	session(NewEd25519Signer("k1", testKey(1)), "rebaixamento")
	r := VerifyFilesPQ(Genesis("t1"), files(), ks, false)
	if r.BrokenAt == 0 || !strings.Contains(r.Err, "downgrade") {
		t.Fatalf("rebaixamento aceito: %+v", r)
	}
	// O verificador legado (só Ed25519) não conhece a chave composta e recusa, em vez de pular o checkpoint.
	if r := VerifyFiles(Genesis("t1"), files(), keys()); r.BrokenAt == 0 {
		t.Fatal("verificador legado aceitou checkpoint composto")
	}
}
