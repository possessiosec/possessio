// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// BK-BAN24: the embedded list passes the checks every fetched list must pass; private, wide, repeated or empty
// lists are refused.
func TestCheckRanges(t *testing.T) {
	cf := Providers["cloudflare"]
	if err := CheckRanges(cf, CloudflareRanges()); err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string]string{
		"private":   "10.1.0.0/16",
		"wide":      "1.0.0.0/7",
		"wide v6":   "173.245.48.0/20\n2000::/8",
		"repeated":  "173.245.48.0/20\n173.245.48.0/20",
		"no ipv4":   "2400:cb00::/32",
		"loopback":  "127.0.0.0/8",
		"multicast": "173.245.48.0/20\nff00::/16",
	} {
		ps, err := ParsePrefixList(l, "\n")
		if err == nil {
			err = CheckRanges(cf, ps)
		}
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// BK-BAN25: additions apply; a list that drops more than half of the current one is held back unless forced.
func TestAcceptUpdate(t *testing.T) {
	cf := Providers["cloudflare"]
	old := CloudflareRanges()
	cur := append(append([]netip.Prefix{}, old...), netip.MustParsePrefix("198.41.192.0/21"))
	cur = cur[1:]
	d, err := AcceptUpdate(cf, old, cur, false)
	if err != nil || len(d.Added) != 1 || len(d.Removed) != 1 {
		t.Fatalf("small change: %+v %v", d, err)
	}
	few := old[:3]
	if _, err := AcceptUpdate(cf, old, few, false); !errors.Is(err, ErrShrink) {
		t.Fatalf("shrink applied: %v", err)
	}
	if _, err := AcceptUpdate(cf, old, few, true); err != nil {
		t.Fatalf("forced: %v", err)
	}
}

// BK-BAN24: fetching needs 200 from every URL, follows no redirect, caps the size and checks the result.
func TestFetchRanges(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v4", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("173.245.48.0/20\n103.21.244.0/22\n"))
	})
	mux.HandleFunc("/v6", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("2400:cb00::/32\n")) })
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/v4", http.StatusFound) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(strings.Repeat("#", 70<<10))) })
	mux.HandleFunc("/private", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("10.0.0.0/8\n")) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	pv := Providers["cloudflare"]
	pv.URLs = []string{srv.URL + "/v4", srv.URL + "/v6"}
	ps, err := FetchRanges(context.Background(), srv.Client(), pv)
	if err != nil || len(ps) != 3 {
		t.Fatalf("%v %v", ps, err)
	}
	for _, bad := range []string{"/moved", "/big", "/private", "/missing"} {
		pv.URLs = []string{srv.URL + bad}
		if _, err := FetchRanges(context.Background(), srv.Client(), pv); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// BK-BAN25: the updated file round-trips and, once loaded, replaces the embedded list for never-ban and real-IP.
func TestRangesFile(t *testing.T) {
	pv := Providers["cloudflare"]
	dir := t.TempDir()
	path := filepath.Join(dir, "cloudflare-ips.txt")
	if ps, err := LoadRanges(pv, path); ps != nil || err != nil {
		t.Fatal("missing file must mean the embedded list")
	}
	ps := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2400:cb00::/32")}
	if err := os.WriteFile(path, []byte(RenderRanges(pv, ps, time.Now())), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadRanges(pv, path)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	UseCloudflareRanges(got)
	defer UseCloudflareRanges(nil)
	if _, err := Target("198.51.100.7", nil); !errors.Is(err, ErrSpared) {
		t.Fatal("an updated Cloudflare range must be spared")
	}
	if _, err := Target("173.245.48.9", nil); err != nil {
		t.Fatal("a range dropped by the update is no longer Cloudflare's")
	}
	_ = os.WriteFile(path, []byte("10.0.0.0/8\n"), 0o600)
	if _, err := LoadRanges(pv, path); err == nil {
		t.Fatal("a bad file was loaded")
	}
}
