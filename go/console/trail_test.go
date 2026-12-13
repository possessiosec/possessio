// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
)

// The console keeps its own chained, signed trail, reopened across restarts
// with the same key.
func TestOwnTrailChainedSignedAndReopened(t *testing.T) {
	dir := t.TempDir()
	clk := func() time.Time { return time.Date(2026, 11, 30, 1, 0, 0, 0, time.UTC) }
	tr, pub, err := openTrail(dir, clk)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []string{"enroll", "login", "logout"} {
		if _, err := tr.Append("console."+ev, []audit.Field{{K: "operator", V: "operador"}, {K: "result", V: "ok"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dir, "audit-pq.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v", err)
	}
	tr2, pub2, err := openTrail(dir, clk)
	if err != nil || !reflect.DeepEqual(pub2, pub) || len(pub) != 1 {
		t.Fatalf("reopen: %v same key %v", err, reflect.DeepEqual(pub2, pub))
	}
	if _, err := tr2.Append("console.login", []audit.Field{{K: "operator", V: "operador"}, {K: "result", V: "ok"}}); err != nil {
		t.Fatal(err)
	}
	if err := tr2.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTrails([]TrailSource{{Dir: filepath.Join(dir, "audit"), Keys: pub}}, 100)
	if err != nil || len(got) != 1 {
		t.Fatalf("read %v %+v", err, got)
	}
	r := got[0]
	if r.ID != trailID || r.BrokenAt != 0 || r.Lines < 4 || r.StartsAfterRetention {
		t.Fatalf("report %+v", r)
	}
	if r.Checkpoints == 0 || r.CheckpointsBad != 0 || r.CheckpointsUnchecked != 0 || r.LastCheckpoint == nil || !r.LastCheckpoint.Verified {
		t.Fatalf("checkpoints %+v", r)
	}
	if r.Entries[0].Type == "" || r.Entries[0].Seq < r.Entries[len(r.Entries)-1].Seq {
		t.Fatalf("entries must be newest first: %+v", r.Entries)
	}
	var login bool
	for _, e := range r.Entries {
		if e.Type == "console.login" && e.Fields["operator"] == "operador" {
			login = true
		}
	}
	if !login {
		t.Fatalf("entries %+v", r.Entries)
	}
}

// Editing a line breaks the chain and the screen says where (ST-380).
func TestTamperedTrailReported(t *testing.T) {
	dir := t.TempDir()
	tr, pub, err := openTrail(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := tr.Append("console.login", []audit.Field{{K: "operator", V: "ana"}, {K: "result", V: "ok"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "audit", trailID+"-*.log"))
	if len(segs) == 0 {
		t.Fatal("no segment")
	}
	root, err := os.OpenRoot(filepath.Join(dir, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(segs[0])
	b, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(name, []byte(strings.Replace(string(b), `"operator":"ana"`, `"operator":"eve"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTrails([]TrailSource{{Dir: filepath.Join(dir, "audit"), Keys: pub}}, 100)
	if err != nil || len(got) != 1 || got[0].BrokenAt == 0 {
		t.Fatalf("tampering not reported: %v %+v", err, got)
	}
}

// A trail of another component without its key: chain checked, signatures
// marked as not checked, never as valid.
func TestForeignTrailWithoutKey(t *testing.T) {
	dir := t.TempDir()
	tr, _, err := openTrail(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Append("console.login", []audit.Field{{K: "result", V: "ok"}}); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTrails([]TrailSource{{Dir: filepath.Join(dir, "audit")}}, 100)
	if err != nil || len(got) != 1 {
		t.Fatal(err)
	}
	if got[0].BrokenAt != 0 || got[0].CheckpointsUnchecked == 0 || (got[0].LastCheckpoint != nil && got[0].LastCheckpoint.Verified) {
		t.Fatalf("%+v", got[0])
	}
}

func TestMissingTrailDirIsAnErrorNotData(t *testing.T) {
	got, err := ReadTrails([]TrailSource{{Dir: filepath.Join(t.TempDir(), "nope")}}, 10)
	if err != nil || len(got) != 1 || got[0].Error == "" {
		t.Fatalf("%v %+v", err, got)
	}
}

// S-0057 (BK-PQ04, BK-PQ07, ST-734, ST-738): uma console com a chave Ed25519 antiga passa a assinar com a composta na primeira partida, a tela
// continua conferindo os checkpoints antigos e recusa um Ed25519 depois do composto (BK-PQ04).
func TestTrailMigratesLegacyKeyToComposite(t *testing.T) {
	dir := t.TempDir()
	clk := func() time.Time { return time.Date(2026, 11, 30, 1, 0, 0, 0, time.UTC) }
	legacy := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	if err := os.WriteFile(filepath.Join(dir, trailKeyFile), []byte(base64.StdEncoding.EncodeToString(legacy.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "audit"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(s audit.Signer) {
		tr, err := audit.Open(filepath.Join(dir, "audit"), audit.Options{ID: trailID, Signer: s, CheckpointEvery: 50, CheckpointInterval: time.Hour, Clock: clk})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tr.Append("console.login", []audit.Field{{K: "operator", V: "operador"}}); err != nil {
			t.Fatal(err)
		}
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
	}
	write(audit.NewEd25519Signer(trailKeyID, legacy)) // antes da S-0057
	tr, keys, err := openTrail(dir, clk)
	if err != nil || len(keys) != 2 {
		t.Fatalf("open: %v keys %d", err, len(keys))
	}
	if _, err := tr.Append("console.login", []audit.Field{{K: "operator", V: "operador"}}); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTrails([]TrailSource{{Dir: filepath.Join(dir, "audit"), Keys: keys}}, 100)
	if err != nil || got[0].BrokenAt != 0 || got[0].Checkpoints != 2 || got[0].CheckpointsBad != 0 || got[0].LastCheckpoint.Key != trailPQKeyID {
		t.Fatalf("migração: %v %+v", err, got)
	}
	write(audit.NewEd25519Signer(trailKeyID, legacy)) // rebaixamento com a chave antiga
	got, _ = ReadTrails([]TrailSource{{Dir: filepath.Join(dir, "audit"), Keys: keys}}, 100)
	if got[0].CheckpointsBad != 1 || got[0].LastCheckpoint.Verified {
		t.Fatalf("checkpoint Ed25519 depois do composto foi aceito: %+v", got[0])
	}
}
