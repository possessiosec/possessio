// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package applimit

import (
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"testing"
)

// shellValue reads NAME='...' or NAME=... from deploy/container/lib/apps-max.sh.
func shellValue(t *testing.T, src, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + name + `='?([^'\n]*)'?$`).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("%s not found in apps-max.sh", name)
	}
	return m[1]
}

// BK-CD92: the installer's scripts and the Go side use the same ceiling, and the count pattern of the scripts accepts
// exactly 1..Max (no leading zero, nothing above).
func TestShellCeilingMatches(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/container/lib/apps-max.sh")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if v := shellValue(t, src, "POSSESSIO_APPS_MAX"); v != strconv.Itoa(Max) {
		t.Fatalf("POSSESSIO_APPS_MAX=%s, go/applimit.Max=%d", v, Max)
	}
	count := regexp.MustCompile(`^` + shellValue(t, src, "APPS_COUNT_RE") + `$`)
	index := regexp.MustCompile(`^` + shellValue(t, src, "APPS_INDEX_RE") + `$`)
	for n := -1; n <= 1000; n++ {
		s := strconv.Itoa(n)
		if got, want := count.MatchString(s), Count(n); got != want {
			t.Errorf("APPS_COUNT_RE on %s: %v, want %v", s, got, want)
		}
		_, ok := Index(s)
		if ok && !index.MatchString(s) {
			t.Errorf("APPS_INDEX_RE refuses index %s", s)
		}
	}
	for _, s := range []string{"0", "01", "007", "1000", "", " 1", "1a", "+1"} {
		if count.MatchString(s) {
			t.Errorf("APPS_COUNT_RE accepts %q", s)
		}
		if _, ok := Index(s); ok {
			t.Errorf("Index accepts %q", s)
		}
	}
	if _, ok := Index("129"); ok {
		t.Error("Index accepts 129")
	}
	if n, ok := Index("128"); !ok || n != 128 {
		t.Error("Index refuses 128")
	}
}

// The shell helper apps_index_ok agrees with Index on the edges.
func TestShellIndexHelper(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Fatal("sh ausente")
	}
	for s, want := range map[string]bool{"1": true, "9": true, "10": true, "99": true, "100": true, "128": true, "129": false, "0": false, "010": false, "1000": false} {
		cmd := exec.Command("sh", "-c", `. ../../deploy/container/lib/apps-max.sh; apps_index_ok "$IDX"`)
		cmd.Env = append(os.Environ(), "IDX="+s)
		got := cmd.Run() == nil
		if got != want {
			t.Errorf("apps_index_ok %s: %v, want %v", s, got, want)
		}
		if _, ok := Index(s); ok != want {
			t.Errorf("Index %s: %v", s, ok)
		}
	}
}
