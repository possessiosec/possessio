// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package tail

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// drainAll polls until the tailer has caught up, checking each call's cap.
func drainAll(t *testing.T, tl *Tailer, maxCalls int) []string {
	t.Helper()
	var all []string
	for i := 0; i < maxCalls; i++ {
		ls, _, err := tl.Poll()
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, l := range ls {
			n += len(l.Text) + 1
		}
		if len(ls) > MaxPollLines || n > MaxPollBytes+MaxLine {
			t.Fatalf("one poll returned %d lines, %d bytes", len(ls), n)
		}
		all = append(all, texts(ls)...)
		if !tl.Behind() {
			return all
		}
	}
	t.Fatalf("still behind after %d polls", maxCalls)
	return nil
}

func flood(t *testing.T, p, prefix string, n int, pad int) []string {
	t.Helper()
	var b strings.Builder
	want := make([]string, 0, n)
	for i := 0; i < n; i++ {
		s := fmt.Sprintf("%s%d %s", prefix, i, strings.Repeat("x", pad))
		want = append(want, s)
		b.WriteString(s)
		b.WriteByte('\n')
	}
	appendTo(t, p, b.String())
	return want
}

// A hostile flood between two ticks is read in bounded slices: no single
// Poll returns more than MaxPollBytes or MaxPollLines, and every line still
// arrives once, in order.
func TestFloodIsReadInBoundedPolls(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	tl := New(p, State{})
	poll(t, tl)
	want := flood(t, p, "big", 3*MaxPollBytes/200, 200) // about three slices of bytes
	got := drainAll(t, tl, 20)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %d lines, want %d", len(got), len(want))
	}
	want = flood(t, p, "s", 3*MaxPollLines, 0) // short lines: the line cap binds first
	got = drainAll(t, tl, 20)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %d short lines, want %d", len(got), len(want))
	}
}

// Rotation while the tailer is behind: the rest of the old file is read
// before the new one, nothing lost.
func TestRotationWhileBehindLosesNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the file is not held between polls on Windows")
	}
	p := filepath.Join(t.TempDir(), "audit.log")
	tl := New(p, State{})
	poll(t, tl)
	want := flood(t, p, "old", 2*MaxPollLines, 10)
	if _, _, err := tl.Poll(); err != nil {
		t.Fatal(err)
	}
	if !tl.Behind() {
		t.Fatal("not behind after a capped poll")
	}
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	newer := flood(t, p, "new", 10, 0)
	got := drainAll(t, tl, 20)
	all := append(want[MaxPollLines:], newer...)
	if strings.Join(got, "\n") != strings.Join(all, "\n") {
		t.Fatalf("got %d lines, want %d", len(got), len(all))
	}
}

// SkipToEnd starts a fresh reader at the end of a large log in one call, so
// the past of the log is never read as new.
func TestSkipToEnd(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	flood(t, p, "past", 3*MaxPollLines, 50)
	appendTo(t, p, "partial")
	tl := New(p, State{})
	if err := tl.SkipToEnd(); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p, " end\nnow\n")
	got, _ := poll(t, tl)
	if strings.Join(got, ",") != "now" {
		t.Fatalf("got %d lines, first %q", len(got), got)
	}
	if err := New(filepath.Join(t.TempDir(), "none.log"), State{}).SkipToEnd(); err != nil {
		t.Fatalf("missing file: %v", err)
	}
}
