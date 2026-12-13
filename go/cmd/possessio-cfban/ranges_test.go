// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/ban"
)

// BK-BAN24, BK-BAN25: update writes the checked list (0644), reports unchanged, holds back a big shrink (exit 3)
// and keeps the file on a failed fetch; every other command then trusts and spares the updated list.
func TestRangesUpdate(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "cloudflare-ips.txt")
	next := append(ban.CloudflareRanges()[1:], netip.MustParsePrefix("198.51.100.0/24"))
	var fail error
	fetchRanges = func(context.Context, ban.Provider) ([]netip.Prefix, error) { return next, fail }
	defer func() {
		fetchRanges = func(ctx context.Context, pv ban.Provider) ([]netip.Prefix, error) {
			return ban.FetchRanges(ctx, nil, pv)
		}
	}()
	r := func(a ...string) (int, string) {
		var o, e bytes.Buffer
		code := run(append([]string{"ranges"}, a...), strings.NewReader(""), &o, &e, time.Now)
		return code, o.String() + e.String()
	}
	if code, msg := r("update", "-out", out); code != 0 || !strings.Contains(msg, "changed +1 -1") {
		t.Fatalf("%d %s", code, msg)
	}
	if st, _ := os.Stat(out); st.Mode().Perm() != 0o644 {
		t.Fatal("list must be 0644")
	}
	if code, msg := r("update", "-out", out); code != 0 || !strings.Contains(msg, "unchanged") {
		t.Fatalf("%d %s", code, msg)
	}
	before, _ := os.ReadFile(filepath.Clean(out))
	next = next[:2]
	if code, msg := r("update", "-out", out); code != 3 || !strings.Contains(msg, "-force") {
		t.Fatalf("shrink: %d %s", code, msg)
	}
	fail = errors.New("down")
	if code, _ := r("update", "-out", out); code != 1 {
		t.Fatal("failed fetch must exit 1")
	}
	if after, _ := os.ReadFile(filepath.Clean(out)); string(after) != string(before) {
		t.Fatal("the list changed after a refused update")
	}
	// the updated list is what the other commands use
	dir2 := setup(t)
	var o, e bytes.Buffer
	if code := run([]string{"render", "-ranges", out, filepath.Join(dir2, "ban.env"), dir2}, strings.NewReader(""), &o, &e, time.Now); code != 0 {
		t.Fatalf("render: %s", e.String())
	}
	_ = os.WriteFile(out, []byte("10.0.0.0/8\n"), 0o600)
	if code := run([]string{"check", "-ranges", out, filepath.Join(dir2, "ban.env")}, strings.NewReader(""), &o, &e, time.Now); code != 2 {
		t.Fatal("a bad list file must stop the helper")
	}
}
