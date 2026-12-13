// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package heal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/fim"
)

// realSite lays a web root, an outside directory an attacker would like to
// reach, and the quarantine and store, all in one temporary file system.
func realSite(t *testing.T) (root, outside, q, store string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, outside, q, store = filepath.Join(base, "www"), filepath.Join(base, "outside"), filepath.Join(base, "quarantine"), filepath.Join(base, "good")
	for _, d := range []string{filepath.Join(root, "lib"), outside} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	w := func(p, s string, mode os.FileMode) {
		if err := os.WriteFile(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	w(filepath.Join(root, "index.php"), "<?php include 'lib/db.php';", 0o644)
	w(filepath.Join(root, "lib", "db.php"), "<?php $db = 1;", 0o640)
	w(filepath.Join(outside, "keep.txt"), "outside", 0o644)
	if err := os.Symlink("lib", filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	if err := PrepareQuarantine(q, []Root{{Path: root}}); err != nil {
		t.Fatal(err)
	}
	return
}

func realList(t *testing.T, root string) List {
	t.Helper()
	res, err := fim.Scan(root, fim.Options{})
	if err != nil {
		t.Fatal(err)
	}
	es, err := FromScan(res, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(List{V: 1, Source: "pipeline", Roots: []RootList{{Root: root, Entries: es}}})
	l, err := ParseList(b)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func realEngine(t *testing.T, root, q, store string) *Engine {
	fs, _ := NewFS(q)
	return &Engine{FS: fs, Store: DirStore{Dir: store}, Roots: []Root{{Path: root}}}
}

// TestLinuxHealsForReal (NT-94 on a real file system): a new shell goes to
// quarantine by rename with its record, an altered script comes back from
// the good copy with its mode, a removed file is restored.
func TestLinuxHealsForReal(t *testing.T) {
	root, _, q, store := realSite(t)
	eng := realEngine(t, root, q, store)
	l := realList(t, root)
	if n, mism, err := eng.Capture(l); err != nil || n != 2 || len(mism) != 0 {
		t.Fatalf("capture %d %v %v", n, mism, err)
	}
	if err := os.WriteFile(filepath.Join(root, "lib", "x.php"), []byte(`<?php eval($_POST[1]);`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.php"), []byte(`<?php system($_GET[1]);`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "lib", "db.php")); err != nil {
		t.Fatal(err)
	}
	evs, err := eng.Heal(l, "list", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.Result != ResultDone {
			t.Fatalf("event %+v", ev)
		}
	}
	if b, _ := os.ReadFile(filepath.Clean(filepath.Join(root, "index.php"))); string(b) != "<?php include 'lib/db.php';" {
		t.Fatalf("index.php: %s", b)
	}
	if fi, _ := os.Stat(filepath.Join(root, "index.php")); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if b, _ := os.ReadFile(filepath.Clean(filepath.Join(root, "lib", "db.php"))); string(b) != "<?php $db = 1;" {
		t.Fatal("removed file not restored")
	}
	if _, err := os.Lstat(filepath.Join(root, "lib", "x.php")); !os.IsNotExist(err) {
		t.Fatal("shell still in the root")
	}
	ents, _ := os.ReadDir(q)
	recs := 0
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			recs++
			b, _ := os.ReadFile(filepath.Clean(filepath.Join(q, e.Name())))
			var r Record
			if json.Unmarshal(b, &r) != nil || r.Root != root {
				t.Fatalf("record %s", b)
			}
		}
	}
	if recs != 2 || len(ents) != 4 {
		t.Fatalf("quarantine holds %d entries, %d records", len(ents), recs)
	}
	if fi, _ := os.Stat(q); fi.Mode().Perm() != 0o700 {
		t.Fatal("quarantine mode")
	}
	if evs, _ := eng.Heal(l, "list", nil, time.Now()); len(evs) != 0 {
		t.Fatalf("second cycle: %+v", evs)
	}
	// What was undone can be found again by its hash (a release notice after the deploy, BK-N241).
	shell := sum([]byte(`<?php eval($_POST[1]);`))
	idx, err := eng.FS.QuarantinedFiles()
	if err != nil || idx[shell] == "" {
		t.Fatalf("quarantined files: %v %v", idx, err)
	}
	if b, err := eng.FS.ReadQuarantined(idx[shell], 1<<20); err != nil || sum(b) != shell {
		t.Fatalf("read back: %v", err)
	}
	if _, err := eng.FS.ReadQuarantined("../www/index.php", 1<<20); err == nil {
		t.Fatal("a quarantine name never leaves the quarantine")
	}
}

// TestLinuxNeverFollowsLinks (NT-96, ST-336): the attacker owns the web
// root and replaces a listed directory with a link to a directory outside.
// Heal quarantines the link as a link, recreates the directory, restores the
// file inside the root, and never writes outside.
func TestLinuxNeverFollowsLinks(t *testing.T) {
	root, outside, q, store := realSite(t)
	eng := realEngine(t, root, q, store)
	l := realList(t, root)
	if _, _, err := eng.Capture(l); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "passwd")); err != nil {
		t.Fatal(err)
	}
	evs, err := eng.Heal(l, "list", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.Result != ResultDone {
			t.Fatalf("event %+v", ev)
		}
	}
	fi, err := os.Lstat(filepath.Join(root, "lib"))
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("lib is a real directory again")
	}
	if b, _ := os.ReadFile(filepath.Clean(filepath.Join(root, "lib", "db.php"))); string(b) != "<?php $db = 1;" {
		t.Fatal("db.php restored inside the root")
	}
	ents, _ := os.ReadDir(outside)
	if len(ents) != 1 || ents[0].Name() != "keep.txt" {
		t.Fatalf("outside touched: %v", ents)
	}
	if _, err := os.Stat("/etc/passwd"); err != nil {
		t.Fatal("the link target must never be moved")
	}
	links := 0
	qe, _ := os.ReadDir(q)
	for _, e := range qe {
		if fi, _ := os.Lstat(filepath.Join(q, e.Name())); fi.Mode()&os.ModeSymlink != 0 {
			links++
		}
	}
	if links != 2 {
		t.Fatalf("both links quarantined as links, got %d", links)
	}
}

// TestLinuxRefusesLinksOnTheWay: a write whose parent is a link fails; a
// root configured through a link is refused; Read does not follow.
func TestLinuxRefusesLinksOnTheWay(t *testing.T) {
	root, outside, q, _ := realSite(t)
	fs, _ := NewFS(q)
	if err := os.Symlink(outside, filepath.Join(root, "out")); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteFile(root, "out/evil.txt", strings.NewReader("x"), sum([]byte("x")), 0o644, os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("write through a link")
	}
	if _, err := os.Stat(filepath.Join(outside, "evil.txt")); !os.IsNotExist(err) {
		t.Fatal("written outside")
	}
	if _, err := fs.Read(root, "current", 1<<20); err == nil {
		t.Fatal("read through a link")
	}
	alias := filepath.Join(filepath.Dir(root), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Scan(alias, 100, 1<<20); err == nil {
		t.Fatal("a root reached through a link")
	}
	if err := fs.WriteFile(root, "index.php", strings.NewReader("tampered"), sum([]byte("other")), 0o644, os.Getuid(), os.Getgid()); err != ErrVerify {
		t.Fatalf("content not matching its hash: %v", err)
	}
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".possessio-heal-") {
			t.Fatal("temporary file left in the root")
		}
	}
	nodes, err := fs.Scan(root, 100, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Path == "current" && (n.Type != fim.TypeSymlink || n.Target != "lib") {
			t.Fatalf("link %+v", n)
		}
		if strings.HasPrefix(n.Path, "current/") || strings.HasPrefix(n.Path, "out/") {
			t.Fatal("walked through a link")
		}
	}
}
