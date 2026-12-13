// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package webcode

import (
	"reflect"
	"testing"

	"possessio/sensor/internal/fim"
)

func TestClassify(t *testing.T) {
	for p, want := range map[string]string{
		"index.php": Executable, "a/b.PHTML": Executable, "x.php7": Executable, "y.phar": Executable,
		"Default.aspx": Executable, "h.ashx": Executable, "s.jsp": Executable, "c.cgi": Executable,
		"site.css": Static, "logo.png": Static, "readme": Static, "php.txt": Static,
	} {
		if got := Classify(p); got != want {
			t.Errorf("%s: got %s want %s", p, got, want)
		}
	}
}

// NT-12 (BK-N50, BK-N51)
func TestNT12NewExecutableInDocrootIsAnEventAndARoute(t *testing.T) {
	old := fim.Result{Entries: []fim.Entry{{Path: "index.php", Type: fim.TypeFile, SHA256: "a"}}}
	cur := fim.Result{Entries: []fim.Entry{
		{Path: "index.php", Type: fim.TypeFile, SHA256: "a"},
		{Path: "shell.php", Type: fim.TypeFile, SHA256: "b"},
		{Path: "new.css", Type: fim.TypeFile, SHA256: "c"},
	}}
	ev := ExecutableChanges(fim.Diff(old, cur))
	if len(ev) != 1 || ev[0].Path != "shell.php" || ev[0].Kind != fim.Added || ev[0].Event != EventWebExecutableChange {
		t.Fatalf("got %+v", ev)
	}
	m := Routes(cur)
	if !has(m, "shell.php", "/shell.php") {
		t.Fatalf("route missing: %+v", m)
	}
	for _, r := range m {
		if r.File == "new.css" {
			t.Fatal("static files are not routes")
		}
	}
}

// NT-13 (BK-N51)
func TestNT13IndexMapsToDirectory(t *testing.T) {
	cur := fim.Result{Entries: []fim.Entry{
		{Path: "dir", Type: fim.TypeDir},
		{Path: "dir/index.php", Type: fim.TypeFile},
		{Path: "Default.aspx", Type: fim.TypeFile},
		{Path: "link.php", Type: fim.TypeSymlink},
	}}
	m := Routes(cur)
	if !has(m, "dir/index.php", "/dir/index.php", "/dir/") || !has(m, "Default.aspx", "/Default.aspx", "/") {
		t.Fatalf("got %+v", m)
	}
	for _, r := range m {
		if r.File == "link.php" {
			t.Fatal("symlinks are not routes; their target may be outside the root")
		}
	}
}

func has(m []Route, file string, paths ...string) bool {
	for _, r := range m {
		if r.File == file {
			return reflect.DeepEqual(r.Paths, paths)
		}
	}
	return false
}
