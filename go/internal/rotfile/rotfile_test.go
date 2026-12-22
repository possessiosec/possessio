// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rotfile

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/telemetry/ingest"
)

func files(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n []string
	for _, e := range es {
		n = append(n, e.Name())
	}
	sort.Strings(n)
	return n
}

// BK-LG02: rotates by size at line boundaries; a follower of the name reads
// every line once, in order, across rotations.
func TestRotateBySizeKeepsLinesWhole(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "decisions.jsonl")
	clock := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	f, err := Open(p, 100, 0, func() time.Time { clock = clock.Add(time.Millisecond); return clock })
	if err != nil {
		t.Fatal(err)
	}
	tail := ingest.NewTail(p, false)
	var got []string
	for i := 0; i < 30; i++ {
		line := strings.Repeat("x", 20) + string(rune('a'+i%26))
		// Write a line in two pieces, as a buffered writer may.
		if _, err := f.Write([]byte(line[:7])); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(line[7:] + "\n")); err != nil {
			t.Fatal(err)
		}
		got = append(got, tail.Poll()...)
	}
	_ = f.Close()
	got = append(got, tail.Poll()...)
	if len(got) != 30 || f.Rotations < 5 {
		t.Fatalf("linhas %d, rotações %d", len(got), f.Rotations)
	}
	for _, l := range got {
		if len(l) != 21 {
			t.Fatalf("linha partida: %q", l)
		}
	}
	for _, n := range files(t, d) {
		b, _ := os.ReadFile(filepath.Clean(filepath.Join(d, n)))
		if len(b) > 0 && b[len(b)-1] != '\n' {
			t.Fatalf("%s termina no meio de uma linha", n)
		}
		fi, _ := os.Stat(filepath.Join(d, n))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s modo %v", n, fi.Mode())
		}
	}
}

func TestRotateByAge(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "feed.jsonl")
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	f, err := Open(p, 0, time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write([]byte("a\n"))
	now = now.Add(30 * time.Minute)
	_, _ = f.Write([]byte("b\n"))
	if len(files(t, d)) != 1 {
		t.Fatal("girou antes da idade")
	}
	now = now.Add(31 * time.Minute)
	_, _ = f.Write([]byte("c\n"))
	if n := files(t, d); len(n) != 2 || n[0] != "feed.jsonl" || !strings.HasPrefix(n[1], "feed.jsonl.20260601T010100") {
		t.Fatalf("%v", n)
	}
}

// A rotation that cannot rename keeps writing to the same file.
func TestRotationFailureKeepsWriting(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "x.jsonl")
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	f, err := Open(p, 1, 0, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write([]byte("a\n"))
	// The rotated name is taken by a non-empty directory: the rename fails.
	blocker := p + "." + now.Format("20060102T150405.000000000Z")
	if err := os.MkdirAll(filepath.Join(blocker, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("b\n")); err != nil {
		t.Fatalf("escrita perdida: %v", err)
	}
	b, _ := os.ReadFile(filepath.Clean(p))
	if string(b) != "a\nb\n" {
		t.Fatalf("%q", b)
	}
}

// BK-DH19: with Keep, only the newest rotated files stay, and a neighbour whose name only looks similar is not touched.
func TestKeepRemovesOldRotations(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "history-feed.log")
	near := filepath.Join(d, "history-feed.log.bak")
	if err := os.WriteFile(near, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	f, err := Open(p, 50, 0, func() time.Time { clock = clock.Add(time.Millisecond); return clock })
	if err != nil {
		t.Fatal(err)
	}
	f.Keep = 1
	tail := ingest.NewTail(p, false)
	n := 0
	for i := 0; i < 40; i++ {
		if _, err := f.Write([]byte(strings.Repeat("y", 24) + "\n")); err != nil {
			t.Fatal(err)
		}
		n += len(tail.Poll())
	}
	_ = f.Close()
	if n += len(tail.Poll()); n != 40 || f.Rotations < 10 {
		t.Fatalf("lines %d, rotations %d", n, f.Rotations)
	}
	if got := files(t, d); len(got) != 3 {
		t.Fatalf("files: %v", got)
	}
}
