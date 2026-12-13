// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// AppendLine devolve a linha exata que foi para o disco: a história do aparelho guarda a mesma linha na memória e
// no pacote de evidência (BK-DH05, BK-DH13).
func TestAppendLineReturnsTheLineOnDisk(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr := openTrail(t, dir, 100, clk)
	l, err := tr.AppendLine("history.request", []Field{{"method", "GET"}, {"status", 200}})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, "t1-000001.log")))
	if !strings.Contains(string(b), l.Text+"\n") || l.Seq != 2 || !strings.HasSuffix(l.Text, `"hash":"`+l.Hash+`"}`) {
		t.Fatalf("linha %+v não é a do disco:\n%s", l, b)
	}
	if n := VerifyChain(l.Prev, []string{l.Text}); n != 0 {
		t.Fatal("a linha devolvida não confere com o prev dela")
	}
}

// MaxSegmentAge fecha o segmento por idade, não só por tamanho: sem isso um segmento pouco movimentado guardaria
// linhas velhas além da retenção (BK-DH08, ST-402).
func TestSegmentClosesByAge(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr, err := Open(dir, Options{ID: "t1", Signer: NewEd25519Signer("k1", testKey(1)), CheckpointEvery: 1000,
		CheckpointInterval: time.Hour, MaxSegmentAge: 30 * time.Minute, Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Append("history.request", []Field{{"n", 1}}); err != nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(29 * time.Minute)
	if _, err := tr.Append("history.request", []Field{{"n", 2}}); err != nil {
		t.Fatal(err)
	}
	if segs, _ := filepath.Glob(filepath.Join(dir, "t1-*.log")); len(segs) != 1 {
		t.Fatalf("fechou cedo: %v", segs)
	}
	clk.t = clk.t.Add(2 * time.Minute)
	if _, err := tr.Append("history.request", []Field{{"n", 3}}); err != nil {
		t.Fatal(err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	if len(segs) != 2 {
		t.Fatalf("segmento com mais de 30 min não fechou: %v", segs)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if r := VerifyFiles(Genesis("t1"), segs, keys()); r.BrokenAt != 0 {
		t.Fatalf("cadeia entre segmentos: %+v", r)
	}
}

// Rotate fecha o segmento atual mesmo sem escrita nova, para que a retenção alcance as linhas dele (Retain nunca
// remove o segmento atual). Um segmento só com a linha de abertura não é rotacionado.
func TestRotateClosesCurrentSegment(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr := openTrail(t, dir, 1000, clk)
	if err := tr.Rotate(); err != nil {
		t.Fatal(err)
	}
	if segs, _ := filepath.Glob(filepath.Join(dir, "t1-*.log")); len(segs) != 1 {
		t.Fatalf("rotacionou um segmento vazio: %v", segs)
	}
	if _, err := tr.Append("history.request", []Field{{"n", 1}}); err != nil {
		t.Fatal(err)
	}
	if err := tr.RotateOlderThan(time.Minute); err != nil {
		t.Fatal(err)
	}
	if segs, _ := filepath.Glob(filepath.Join(dir, "t1-*.log")); len(segs) != 1 {
		t.Fatalf("rotacionou um segmento novo: %v", segs)
	}
	clk.t = clk.t.Add(time.Minute)
	if err := tr.RotateOlderThan(time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := tr.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(25 * time.Hour)
	removed, err := tr.Retain(24 * time.Hour)
	if err != nil || len(removed) != 1 || removed[0] != "t1-000001.log" {
		t.Fatalf("removidos %v, %v", removed, err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	if r := VerifyFiles(Genesis("t1"), segs, keys()); r.BrokenAt != 0 || !r.StartsAfterRetention {
		t.Fatalf("depois de rotacionar e reter: %+v", r)
	}
}

// RetainBytes remove os segmentos fechados mais antigos enquanto o total passar do teto (BK-DH09, ST-409), com a
// mesma linha audit.retention e a causa; nunca o segmento atual nem o que um checkpoint não cobre.
func TestRetainBytesRemovesOldestOverCeiling(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr, _ := Open(dir, Options{ID: "t1", Signer: NewEd25519Signer("k1", testKey(1)), CheckpointEvery: 2,
		CheckpointInterval: time.Hour, MaxSegmentBytes: 700, Clock: clk.now})
	for i := 0; i < 20; i++ {
		if _, err := tr.Append("history.request", []Field{{"pad", strings.Repeat("z", 60)}}); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	removed, err := tr.RetainBytes(1500)
	if err != nil || len(removed) == 0 {
		t.Fatalf("removidos %v, %v", removed, err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	after, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	for _, r := range removed {
		if _, err := os.Stat(filepath.Join(dir, r)); err == nil || r == filepath.Base(before[len(before)-1]) {
			t.Fatalf("%s: removido errado", r)
		}
	}
	if _, err := os.Stat(before[len(before)-1]); err != nil {
		t.Fatal("o segmento atual foi removido")
	}
	all := ""
	for _, p := range after {
		b, _ := os.ReadFile(filepath.Clean(p))
		all += string(b)
	}
	if !strings.Contains(all, `"cause":"capacity"`) {
		t.Fatal("retenção por teto sem a causa")
	}
	if r := VerifyFiles(Genesis("t1"), after, keys()); r.BrokenAt != 0 || !r.StartsAfterRetention {
		t.Fatalf("depois do teto: %+v", r)
	}
}

// Se o próximo segmento não pode ser criado, a trilha segue no atual (achado do teste de expurgo da história).
func TestFailedRotationKeepsTrailWritable(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr := openTrail(t, dir, 1000, clk)
	if _, err := tr.Append("history.request", []Field{{"n", 1}}); err != nil {
		t.Fatal(err)
	}
	// o próximo segmento não pode ser criado: um diretório ocupa o nome dele
	next := filepath.Join(dir, "t1-000002.log")
	if err := os.Mkdir(next, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := tr.Rotate(); err == nil {
		t.Fatal("rotacionou sem poder criar o arquivo")
	}
	if _, err := tr.Append("history.request", []Field{{"n", 2}}); err != nil {
		t.Fatalf("trilha inutilizada depois da falha: %v", err)
	}
	if err := os.Remove(next); err != nil {
		t.Fatal(err)
	}
	if err := tr.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	if r := VerifyFiles(Genesis("t1"), segs, keys()); r.BrokenAt != 0 || len(segs) != 2 {
		t.Fatalf("%v %+v", segs, r)
	}
}
