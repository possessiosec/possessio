// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

// possessio-cfban ranges: the official address list of a provider in front of the edge (BK-BAN24, BK-BAN25).
//
//	ranges update [-provider cloudflare] [-out FILE] [-force]   fetch, check, write when it changed
//	ranges show   [-provider cloudflare] [-out FILE]            the list in use (updated file or embedded)
//
// update prints "unchanged" or "changed +N -M" and exits 0; a list that drops more than half of the current one is
// held back and exits 3 (-force applies it after a person looked); any other failure exits 1 and keeps the file.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/ban"
)

// fetchRanges is replaced in tests.
var fetchRanges = func(ctx context.Context, pv ban.Provider) ([]netip.Prefix, error) {
	return ban.FetchRanges(ctx, nil, pv)
}

func runRanges(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	say := func(code int, f string, a ...any) int {
		w := stdout
		if code != 0 {
			w = stderr
		}
		_, _ = fmt.Fprintf(w, "possessio-cfban: ranges "+f+"\n", a...)
		return code
	}
	if len(args) < 1 {
		return say(2, "update|show")
	}
	sub := args[0]
	fl := flag.NewFlagSet("possessio-cfban ranges "+sub, flag.ContinueOnError)
	fl.SetOutput(stderr)
	var name, out string
	var force bool
	fl.StringVar(&name, "provider", "cloudflare", "provider")
	fl.StringVar(&out, "out", "", "list file (default /etc/possessio/providers/<provider>-ips.txt)")
	fl.BoolVar(&force, "force", false, "apply a list that drops more than half of the current one")
	var source string
	fl.StringVar(&source, "source", "", "list URLs, comma separated (tests only: https://, or http://127.0.0.1)")
	if err := fl.Parse(args[1:]); err != nil || fl.NArg() != 0 {
		return 2
	}
	pv, ok := ban.Providers[name]
	if !ok {
		return say(2, "unknown provider %q", name)
	}
	if out == "" {
		out = ban.RangesPath(name)
	}
	if source != "" {
		pv.URLs = nil
		for _, u := range strings.Split(source, ",") {
			if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://127.0.0.1:") {
				return say(2, "-source must be https:// (or http://127.0.0.1 in tests)")
			}
			pv.URLs = append(pv.URLs, u)
		}
	}
	cur, err := ban.LoadRanges(pv, out)
	if err != nil {
		return say(1, "%s: %v", out, err)
	}
	from := out
	if cur == nil && name == "cloudflare" {
		cur, from = ban.CloudflareRanges(), "embedded list"
	}
	switch sub {
	case "show":
		_, _ = fmt.Fprintf(stdout, "# %s (%s)\n", pv.Label, from)
		for _, p := range cur {
			_, _ = fmt.Fprintln(stdout, p)
		}
		return 0
	case "update":
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		got, err := fetchRanges(ctx, pv)
		if err != nil {
			return say(1, "%s: %v; the current list stays", pv.Label, err)
		}
		d, err := ban.AcceptUpdate(pv, cur, got, force)
		if errors.Is(err, ban.ErrShrink) {
			say(0, "%s: %d range(s) would be removed: %v", pv.Label, len(d.Removed), d.Removed)
			return say(3, "%v (run with -force after checking %v)", err, pv.URLs)
		}
		if err != nil {
			return say(1, "%s: %v; the current list stays", pv.Label, err)
		}
		if len(d.Added) == 0 && len(d.Removed) == 0 && from == out {
			return say(0, "%s: unchanged (%d ranges)", pv.Label, len(got))
		}
		if err := writeAtomic(out, ban.RenderRanges(pv, got, now())); err != nil {
			return say(1, "%s: %v", out, err)
		}
		return say(0, "%s: changed +%d -%d (%d ranges) added=%v removed=%v", pv.Label, len(d.Added), len(d.Removed), len(got), d.Added, d.Removed)
	}
	return say(2, "update|show")
}

// writeAtomic replaces a public file (0644) through os.Root: temporary file and rename in the same directory.
func writeAtomic(path, content string) error {
	path = filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("%s: directory missing", filepath.Dir(path))
	}
	defer func() { _ = root.Close() }()
	base := filepath.Base(path)
	tmp := "." + base + ".tmp"
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Chmod(tmp, 0o644); err != nil {
		return err
	}
	return root.Rename(tmp, base)
}
