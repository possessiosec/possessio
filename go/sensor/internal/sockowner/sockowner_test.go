// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package sockowner

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func fakeProc(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	root := t.TempDir()
	mk := func(pid, exe string, fds map[string]string) {
		dir := filepath.Join(root, pid, "fd")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if exe != "" {
			if err := os.Symlink(exe, filepath.Join(root, pid, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		for n, target := range fds {
			if err := os.Symlink(target, filepath.Join(dir, n)); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("101", "/usr/sbin/php-fpm", map[string]string{"0": "/dev/null", "5": "socket:[7001]"})
	mk("202", "/tmp/.x/beacon (deleted)", map[string]string{"3": "socket:[7002]", "4": "pipe:[9]"})
	mk("303", "", map[string]string{"3": "socket:[7003]"}) // exe unreadable (another account)
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o750); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestLookupNamesTheExecutable: each wanted inode gets the executable that
// holds it; one whose process cannot be read stays unknown (BK-N200).
func TestLookupNamesTheExecutable(t *testing.T) {
	got := Lookup(fakeProc(t), map[uint64]bool{7001: true, 7002: true, 7003: true, 9999: true})
	if got[7001] != "/usr/sbin/php-fpm" || got[7002] != "/tmp/.x/beacon" {
		t.Fatalf("got %v", got)
	}
	if _, ok := got[7003]; ok {
		t.Fatal("an unreadable exe must stay unknown")
	}
	if _, ok := got[9999]; ok {
		t.Fatal("nobody holds 9999")
	}
}

func TestLookupWithoutProcOrWants(t *testing.T) {
	if len(Lookup(filepath.Join(t.TempDir(), "none"), map[uint64]bool{1: true})) != 0 {
		t.Fatal("no /proc, nothing found")
	}
	if len(Lookup(fakeProc(t), nil)) != 0 {
		t.Fatal("nothing wanted, nothing read")
	}
}
