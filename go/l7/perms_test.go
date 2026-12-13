// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package l7

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// walkLayer visits every entry of the version the current symlink points to.
func walkLayer(t *testing.T, root string, visit func(path string, info fs.FileInfo)) {
	t.Helper()
	target, err := os.Readlink(filepath.Join(root, "current"))
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.Walk(filepath.Join(root, target), func(p string, info fs.FileInfo, err error) error {
		if err != nil {
			return err
		}
		visit(p, info)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func gidOf(t *testing.T, info fs.FileInfo) int {
	t.Helper()
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("no Stat_t for %s", info.Name())
	}
	return int(st.Gid)
}

// BK-L7-22: the layer is 0750 for folders and 0640 for files, whatever the umask of the writer, so Envoy reads it
// through the shared group and nobody else does. No world bits, no group write.
func TestWriteRuntimeModesIgnoreTheUmask(t *testing.T) {
	for _, mask := range []int{0, 0o022, 0o077} {
		old := syscall.Umask(mask)
		root := t.TempDir()
		err := WriteRuntime(root, Paranoia, Reference(Paranoia))
		syscall.Umask(old)
		if err != nil {
			t.Fatalf("umask %o: %v", mask, err)
		}
		files := 0
		walkLayer(t, root, func(p string, info fs.FileInfo) {
			want := fs.FileMode(0o640)
			if info.IsDir() {
				want = 0o750
			} else {
				files++
			}
			if info.Mode().Perm() != want {
				t.Errorf("umask %o: %s is %o, want %o", mask, p, info.Mode().Perm(), want)
			}
		})
		if files == 0 {
			t.Fatalf("umask %o: no file written", mask)
		}
	}
}

// The writer and Envoy share a group: by default the layer takes the group of the runtime root (created by the
// installer, setgid), so a writer whose primary group differs still hands the files to Envoy's group.
func TestWriteRuntimeTakesTheGroupOfTheRoot(t *testing.T) {
	root := t.TempDir()
	group := otherGroup(t)
	if err := os.Chown(root, -1, group); err != nil {
		t.Fatal(err)
	}
	if err := WriteRuntime(root, Normal, Reference(Paranoia)); err != nil {
		t.Fatal(err)
	}
	walkLayer(t, root, func(p string, info fs.FileInfo) {
		if g := gidOf(t, info); g != group {
			t.Errorf("%s has gid %d, want the root's %d", p, g, group)
		}
	})
	link, err := os.Lstat(filepath.Join(root, "current"))
	if err != nil || gidOf(t, link) != group {
		t.Fatalf("current must belong to the shared group too: %v", err)
	}
}

func TestWriteRuntimeWithAnExplicitGroup(t *testing.T) {
	root := t.TempDir()
	group := otherGroup(t)
	if err := WriteRuntimeWith(root, Paranoia, Reference(Paranoia), RuntimeOptions{GID: group}); err != nil {
		t.Fatal(err)
	}
	walkLayer(t, root, func(p string, info fs.FileInfo) {
		if g := gidOf(t, info); g != group {
			t.Errorf("%s has gid %d, want %d", p, g, group)
		}
	})
}

// A group the writer does not belong to is refused before anything goes live: the old layer stays current.
func TestWriteRuntimeRefusesAForeignGroupAndKeepsTheOldLayer(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may chown to any group")
	}
	root := t.TempDir()
	if err := WriteRuntime(root, Normal, Reference(Paranoia)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Readlink(filepath.Join(root, "current"))
	if err := WriteRuntimeWith(root, Paranoia, Reference(Paranoia), RuntimeOptions{GID: foreignGroup(t)}); err == nil {
		t.Fatal("foreign group accepted")
	}
	after, _ := os.Readlink(filepath.Join(root, "current"))
	if after != before {
		t.Fatalf("current moved to %q after a failed write", after)
	}
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") || (strings.HasPrefix(e.Name(), "v-") && e.Name() != before) {
			t.Errorf("leftover %s after a failed write", e.Name())
		}
	}
}

// Every file is written to a temporary name in its own folder and renamed: nothing temporary is left behind.
func TestWriteRuntimeLeavesNoTemporaryFile(t *testing.T) {
	root := t.TempDir()
	if err := WriteRuntime(root, Paranoia, Reference(Paranoia)); err != nil {
		t.Fatal(err)
	}
	walkLayer(t, root, func(p string, info fs.FileInfo) {
		if strings.HasPrefix(info.Name(), ".") {
			t.Errorf("temporary file left: %s", p)
		}
	})
}

// otherGroup is a supplementary group of this user different from the primary one; tests that need it skip
// without one (the default root group is then the primary group and the check is trivial).
func otherGroup(t *testing.T) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		if g != os.Getgid() {
			return g
		}
	}
	t.Skip("this user has no supplementary group")
	return -1
}

func foreignGroup(t *testing.T) int {
	t.Helper()
	groups, _ := os.Getgroups()
	in := map[int]bool{os.Getgid(): true}
	for _, g := range groups {
		in[g] = true
	}
	for g := 54321; g < 54400; g++ {
		if !in[g] {
			return g
		}
	}
	t.Skip("no foreign gid found")
	return -1
}

func TestParseGroup(t *testing.T) {
	if g, err := ParseGroup(""); err != nil || g != -1 {
		t.Fatalf("empty: %d %v", g, err)
	}
	if g, err := ParseGroup("1729"); err != nil || g != 1729 {
		t.Fatalf("number: %d %v", g, err)
	}
	for _, bad := range []string{"-1", "possessio-no-such-group-x", "1.5"} {
		if _, err := ParseGroup(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
