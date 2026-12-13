// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package tail

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func appendTo(t *testing.T, p, s string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Clean(p), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func texts(ls []Line) []string {
	var out []string
	for _, l := range ls {
		out = append(out, l.Text)
	}
	return out
}

func poll(t *testing.T, tl *Tailer) ([]string, []string) {
	t.Helper()
	ls, evs, err := tl.Poll()
	if err != nil {
		t.Fatal(err)
	}
	return texts(ls), evs
}

func TestPartialLineWaitsForNewline(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access.log")
	appendTo(t, p, "a\nb")
	tl := New(p, State{})
	got, _ := poll(t, tl)
	if strings.Join(got, ",") != "a" {
		t.Fatalf("got %v", got)
	}
	appendTo(t, p, "c\n")
	got, _ = poll(t, tl)
	if strings.Join(got, ",") != "bc" {
		t.Fatalf("got %v", got)
	}
}

// NT-06 (BK-N31): rotation by rename.
func TestNT06RotationByRenameDeliversEveryLineOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("rename of an open file differs on Windows")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	appendTo(t, p, "1\n2\n")
	tl := New(p, State{})
	got, _ := poll(t, tl)
	appendTo(t, p, "3\n")
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p+".1", "4\n") // written by the server just before reopening
	appendTo(t, p, "5\n")
	more, evs := poll(t, tl)
	got = append(got, more...)
	if strings.Join(got, ",") != "1,2,3,4,5" {
		t.Fatalf("got %v", got)
	}
	if len(evs) != 1 || evs[0] != EventRotated {
		t.Fatalf("events %v", evs)
	}
}

// NT-06 (BK-N31): truncation.
func TestNT06TruncationRestartsAndIsReported(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.log")
	appendTo(t, p, "aaaa\nbbbb\n")
	tl := New(p, State{})
	poll(t, tl)
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p, "c\n")
	got, evs := poll(t, tl)
	if strings.Join(got, ",") != "c" || len(evs) != 1 || evs[0] != EventTruncated {
		t.Fatalf("got %v events %v", got, evs)
	}
}

// NT-07 (BK-N32)
func TestNT07LongLineIsCutAndFlagged(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.log")
	appendTo(t, p, strings.Repeat("x", 100<<10)+"\nnext\n")
	tl := New(p, State{})
	ls, _, err := tl.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if len(ls) != 2 || len(ls[0].Text) != MaxLine || !ls[0].Truncated || ls[1].Text != "next" || ls[1].Truncated {
		t.Fatalf("got %d lines, first len %d", len(ls), len(ls[0].Text))
	}
}

func TestStateResumesWithoutDuplicates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	appendTo(t, p, "1\n2\n")
	tl := New(p, State{})
	ls, _, _ := tl.Poll()
	st := tl.State()
	tl.Close()
	if ls[1].Offset != 2 {
		t.Fatalf("offset of line 2 is %d", ls[1].Offset)
	}
	appendTo(t, p, "3\n")
	tl2 := New(p, st)
	got, _ := poll(t, tl2)
	if strings.Join(got, ",") != "3" {
		t.Fatalf("got %v", got)
	}
}

func TestMissingFileIsNotAnError(t *testing.T) {
	tl := New(filepath.Join(t.TempDir(), "later.log"), State{})
	got, _ := poll(t, tl)
	if len(got) != 0 {
		t.Fatal("lines from nowhere")
	}
}
