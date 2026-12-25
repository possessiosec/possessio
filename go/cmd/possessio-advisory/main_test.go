// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/advisory"
)

func repo(t *testing.T, ver string) string {
	t.Helper()
	root := t.TempDir()
	lock := "envoy envoyproxy/envoy distroless-v" + ver + " sha256:" + strings.Repeat("1", 64) + "\n" +
		"envoy-lab envoyproxy/envoy v" + ver + " sha256:" + strings.Repeat("3", 64) + "\n"
	write(t, filepath.Join(root, advisory.LockFile), lock)
	write(t, filepath.Join(root, "deploy/lab/compose.yaml"),
		"x:\n  image: ${E:-envoyproxy/envoy:v"+ver+"@sha256:"+strings.Repeat("3", 64)+"}\n")
	return root
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fx(name string) string { return filepath.Join("..", "..", "advisory", "testdata", name) }

func runFx(t *testing.T, root, now string, extra ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	args := append([]string{"envoy", "-root", root, "-advisories", fx("envoy-advisories-2026-12.json"),
		"-releases", fx("envoy-releases-2026-12.json"), "-now", now}, extra...)
	code := run(args, &out, &errb, advisory.Client{})
	return code, out.String() + errb.String()
}

// BK-EX63: the exit code tells the job what to do.
func TestRunExitCodes(t *testing.T) {
	code, out := runFx(t, repo(t, "1.36.13"), "2026-12-11T21:00:00Z")
	if code != advisory.ExitTriage || !strings.Contains(out, "linha fora de suporte") {
		t.Fatalf("today: %d\n%s", code, out)
	}
	if code, out = runFx(t, repo(t, "1.36.11"), "2026-10-12T00:00:00Z"); code != advisory.ExitPending {
		t.Fatalf("pending: %d\n%s", code, out)
	}
	if code, out = runFx(t, repo(t, "1.36.11"), "2026-10-24T00:00:00Z"); code != advisory.ExitOverdue || !strings.Contains(out, "PRAZO VENCIDO") {
		t.Fatalf("overdue: %d\n%s", code, out)
	}
}

// BK-EX65: the patch is written and the repository is left as it was.
func TestRunPatch(t *testing.T) {
	root := repo(t, "1.36.11")
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	before, _ := r.ReadFile(advisory.LockFile)
	p := filepath.Join(t.TempDir(), "envoy.diff")
	code, out := runFx(t, root, "2026-10-12T00:00:00Z", "-patch", p)
	if code != advisory.ExitPending || !strings.Contains(out, "não foi aplicado") {
		t.Fatalf("%d\n%s", code, out)
	}
	diff, err := os.ReadFile(filepath.Clean(p))
	if err != nil || !strings.Contains(string(diff), "+envoy envoyproxy/envoy distroless-v1.36.12 -\n") ||
		!strings.Contains(string(diff), "+  image: ${E:-envoyproxy/envoy:v1.36.12}\n") {
		t.Fatalf("diff %v\n%s", err, diff)
	}
	after, _ := r.ReadFile(advisory.LockFile)
	if !bytes.Equal(before, after) {
		t.Fatal("lockfile changed")
	}
}

func TestRunUsageAndErrors(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{
		nil, {"nginx"}, {"envoy"}, {"envoy", "-fetch", "-advisories", "a"}, {"envoy", "-advisories", "a"},
		{"envoy", "-fetch", "-now", "ontem"},
	} {
		if code := run(args, &out, &errb, advisory.Client{}); code != advisory.ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
	code, _ := runFx(t, t.TempDir(), "2026-12-11T00:00:00Z")
	if code != advisory.ExitError {
		t.Fatalf("missing lockfile: %d", code)
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	write(t, empty, "[]")
	code = run([]string{"envoy", "-root", repo(t, "1.36.13"), "-advisories", empty, "-releases", empty}, &out, &errb, advisory.Client{})
	if code != advisory.ExitError {
		t.Fatalf("empty source: %d", code)
	}
}
