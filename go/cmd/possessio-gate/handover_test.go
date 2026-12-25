// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/gate"
)

func sharedGate(t *testing.T, path string) (*gate.JSONDecisionLog, *sharedLog) {
	t.Helper()
	s, err := openShared(path, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return gate.NewJSONDecisionLogFrom(func() (io.Writer, string) {
		w, own := s.open()
		if own {
			return w, "genesis"
		}
		return w, resumeChain(path, "genesis")
	}, 1024), s
}

func logLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func waitLines(t *testing.T, path string, n int) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if b, _ := os.ReadFile(filepath.Clean(path)); strings.Count(string(b), "\n") >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d lines never came", n)
}

// BK-OP62, ST-1223: two gates decide at the same time and the file is still one chain, with every decision of both.
func TestTwoGatesOneChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	old, oldFile := sharedGate(t, path)
	old.Record(gate.DecisionRecord{RID: "old-0"})
	waitLines(t, path, 1) // the old one holds the lock
	next, nextFile := sharedGate(t, path)
	for i := range 50 {
		old.Record(gate.DecisionRecord{RID: "old-" + strconv.Itoa(i+1)})
		next.Record(gate.DecisionRecord{RID: "new-" + strconv.Itoa(i)})
	}
	waitLines(t, path, 51)
	time.Sleep(150 * time.Millisecond)
	if strings.Contains(strings.Join(logLines(t, path), "\n"), "new-") {
		t.Fatal("the new gate wrote while the old one held the file")
	}
	oldFile.cancel()
	old.Close()
	oldFile.close()
	waitLines(t, path, 101)
	nextFile.cancel()
	next.Close()
	nextFile.close()
	l := logLines(t, path)
	if len(l) != 101 {
		t.Fatalf("%d lines", len(l))
	}
	if n := audit.VerifyChain("genesis", l); n != 0 {
		t.Fatalf("chain broken at line %d", n)
	}
	runtime.KeepAlive(oldFile) // the lock passes on close, not when the collector finalizes the file of the old one
}

// BK-OP62: the change is undone while the new gate still waits. Its decisions are kept apart, the chain of the gate
// that stayed is whole, and the next start does not take the wrong file for the end of the chain.
func TestUndoneHandoverKeepsBoth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	old, oldFile := sharedGate(t, path)
	old.Record(gate.DecisionRecord{RID: "old"})
	waitLines(t, path, 1)
	next, nextFile := sharedGate(t, path)
	next.Record(gate.DecisionRecord{RID: "new"})
	nextFile.cancel()
	next.Close()
	nextFile.close()
	own, _ := filepath.Glob(path + handoverMark + "*")
	if len(own) != 1 {
		t.Fatalf("own files: %v", own)
	}
	if l := logLines(t, own[0]); len(l) != 1 || !strings.Contains(l[0], `"rid":"new"`) || audit.VerifyChain("genesis", l) != 0 {
		t.Fatalf("own file: %q", l)
	}
	old.Record(gate.DecisionRecord{RID: "old-2"})
	oldFile.cancel()
	old.Close()
	oldFile.close()
	l := logLines(t, path)
	if len(l) != 2 || audit.VerifyChain("genesis", l) != 0 {
		t.Fatalf("log: %q", l)
	}
	if err := os.Rename(path, path+".20260101T000000.000000000Z"); err != nil {
		t.Fatal(err)
	}
	if h := resumeChain(path, "genesis"); h == "genesis" || !strings.Contains(l[1], h) {
		t.Fatalf("resumed from %q", h)
	}
}

// BK-OP62: a lock nobody releases does not cost decisions; the gate writes after the wait.
func TestSharedLogGivesUpWaiting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	a, err := openShared(path, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	a.open()
	b, err := openShared(path, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	b.wait = 20 * time.Millisecond
	if w, own := b.open(); own || w == nil {
		t.Fatal("did not write to the log")
	}
	b.close()
	a.close()
	if _, err := openShared(filepath.Join(t.TempDir(), "no", "x"), 0, 0, 0); err == nil {
		t.Fatal("wrong path accepted")
	}
}
