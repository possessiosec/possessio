// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fim

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func tree(t *testing.T) string {
	root := t.TempDir()
	write(t, filepath.Join(root, "index.php"), "<?php echo 1;")
	write(t, filepath.Join(root, "css", "site.css"), "body{}")
	write(t, filepath.Join(root, "admin", "users.php"), "<?php ?>")
	write(t, filepath.Join(root, "old.txt"), "old")
	return root
}

func scan(t *testing.T, root string, opt Options) Result {
	t.Helper()
	r, err := Scan(root, opt)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func find(r Result, path string) *Entry {
	for i := range r.Entries {
		if r.Entries[i].Path == path {
			return &r.Entries[i]
		}
	}
	return nil
}

// NT-01 (BK-N40, BK-N42)
func TestNT01UnchangedTreeSameRootEmptyDiff(t *testing.T) {
	root := tree(t)
	a := scan(t, root, Options{})
	b := scan(t, root, Options{})
	if a.Root == "" || a.Root != b.Root {
		t.Fatalf("roots differ: %q %q", a.Root, b.Root)
	}
	if d := Diff(a, b); len(d) != 0 {
		t.Fatalf("diff not empty: %+v", d)
	}
	e := find(a, "index.php")
	if e == nil || e.Type != TypeFile || len(e.SHA256) != 64 || e.Size != 13 {
		t.Fatalf("bad entry: %+v", e)
	}
	if find(a, "css") == nil || find(a, "css/site.css") == nil {
		t.Fatal("paths must be relative with forward slashes")
	}
}

func TestEntriesSortedAndRootIndependentOfLocation(t *testing.T) {
	a := scan(t, tree(t), Options{})
	b := scan(t, tree(t), Options{})
	for i := 1; i < len(a.Entries); i++ {
		if a.Entries[i-1].Path >= a.Entries[i].Path {
			t.Fatalf("not sorted: %s >= %s", a.Entries[i-1].Path, a.Entries[i].Path)
		}
	}
	if a.Root != b.Root {
		t.Fatal("same content in two places must give the same root")
	}
}

// NT-02 (BK-N43)
func TestNT02DiffKinds(t *testing.T) {
	root := tree(t)
	a := scan(t, root, Options{})
	write(t, filepath.Join(root, "index.php"), "<?php echo 2;")
	write(t, filepath.Join(root, "shell.php"), "<?php system($_GET['c']);")
	if err := os.Remove(filepath.Join(root, "old.txt")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		// A mudança de permissão (0666, gravável por todos) é o que o FIM tem que apontar; ela é aplicada
		// pelo descritor do arquivo.
		f, err := os.Open(filepath.Clean(filepath.Join(root, "css", "site.css")))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Chmod(0o666); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	b := scan(t, root, Options{})
	got := map[string]string{}
	for _, c := range Diff(a, b) {
		got[c.Path] = c.Kind
	}
	want := map[string]string{"index.php": Modified, "shell.php": Added, "old.txt": Removed}
	if runtime.GOOS != "windows" {
		want["css/site.css"] = Metadata
	}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for p, k := range want {
		if got[p] != k {
			t.Fatalf("%s: got %q want %q (all: %v)", p, got[p], k, got)
		}
	}
	if a.Root == b.Root {
		t.Fatal("root must change")
	}
}

// NT-03 (BK-N41)
func TestNT03SymlinkRecordedNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privilege on Windows")
	}
	root := tree(t)
	outside := filepath.Join(t.TempDir(), "secret")
	write(t, outside, "s3cret")
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(root, "dirlink")); err != nil {
		t.Fatal(err)
	}
	r := scan(t, root, Options{})
	e := find(r, "link")
	if e == nil || e.Type != TypeSymlink || e.Target != outside || e.SHA256 != "" {
		t.Fatalf("bad symlink entry: %+v", e)
	}
	if find(r, "dirlink/secret") != nil {
		t.Fatal("followed a directory symlink")
	}
}

// NT-04 (BK-N41, BK-N23)
func TestNT04TooLargeAndUnreadableDoNotStopTheScan(t *testing.T) {
	root := tree(t)
	write(t, filepath.Join(root, "big.bin"), "01234567890123456789")
	write(t, filepath.Join(root, "locked.php"), "x")
	orig := openFile
	defer func() { openFile = orig }()
	openFile = func(p string) (io.ReadCloser, error) {
		if filepath.Base(p) == "locked.php" {
			return nil, os.ErrPermission
		}
		return orig(p)
	}
	r := scan(t, root, Options{MaxFileSize: 15})
	if e := find(r, "big.bin"); e == nil || e.Skipped != SkippedTooLarge || e.SHA256 != "" {
		t.Fatalf("big: %+v", e)
	}
	if e := find(r, "locked.php"); e == nil || e.Skipped != SkippedUnreadable {
		t.Fatalf("locked: %+v", e)
	}
	if e := find(r, "index.php"); e == nil || e.SHA256 == "" {
		t.Fatal("scan stopped after a skipped file")
	}
	if r.Unreadable != 1 {
		t.Fatalf("unreadable count %d", r.Unreadable)
	}
}

func TestMissingRootIsAnError(t *testing.T) {
	_, err := Scan(filepath.Join(t.TempDir(), "nope"), Options{})
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("got %v", err)
	}
}

func TestMerkleEmptyAndDomainSeparation(t *testing.T) {
	if MerkleRoot(nil) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("empty root must be SHA-256 of nothing")
	}
	one := MerkleRoot([][]byte{[]byte("a")})
	two := MerkleRoot([][]byte{[]byte("a"), []byte("b")})
	if one == two || len(one) != 64 {
		t.Fatal("bad merkle")
	}
}
