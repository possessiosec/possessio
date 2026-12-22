// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ops

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// BK-OP55, BK-OP56, ST-1181, ST-1182: as the installer runs it, without the update section, the
// agent measures and never removes a file, says the running version and gives
// the console a copy of the status its group reads, outside the state
// directory, where the audit key is.
func TestMeasureOnlyWithoutUpdate(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// the gate's refusal of a probe without proof (BK-OP57)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
	}))
	defer app.Close()
	cfg := testConfig(t, app.URL)
	cfg.Update, cfg.PauseFlag, cfg.MeasureOnly = nil, "", true
	cfg.Probes[0].AcceptRefusal = true
	cfg.ReleaseEnv = filepath.Join(t.TempDir(), "release.env")
	if err := os.WriteFile(cfg.ReleaseEnv, []byte("# x\nPOSSESSIO_VERSION=1.2.3\nPOSSESSIO_GATE_IMAGE=r/g@sha256:0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Far over the quota: a sparse old file and a new one.
	waf := cfg.Kinds["waf"].Dir
	for i, n := range []string{"old.log", "new.log"} {
		f, err := os.Create(filepath.Clean(filepath.Join(waf, n)))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(5 << 30); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		at := time.Now().Add(time.Duration(i-2) * 24 * time.Hour)
		if err := os.Chtimes(filepath.Join(waf, n), at, at); err != nil {
			t.Fatal(err)
		}
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	a.StatusDir = t.TempDir()
	st, err := a.Round(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(waf, "old.log")); err != nil {
		t.Fatalf("measure_only removed a file: %v", err)
	}
	for _, k := range st.Storage.Kinds {
		if !k.MeasureOnly || k.Kind == "waf" && !k.OverQuota {
			t.Fatalf("kind %+v", k)
		}
	}
	if st.Version != "1.2.3" || st.Update != nil || st.Latency.ErrorRate != 0 {
		t.Fatalf("version %q update %v latency %+v", st.Version, st.Update, st.Latency)
	}
	p := filepath.Join(a.StatusDir, StatusFile)
	info, err := os.Stat(p)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("copy: %v %v", info, err)
	}
	b, err := os.ReadFile(filepath.Clean(p))
	var got Status
	if err != nil || json.Unmarshal(b, &got) != nil || got.Version != "1.2.3" {
		t.Fatalf("copy content: %v %s", err, b)
	}
	ents, _ := os.ReadDir(a.StatusDir)
	if len(ents) != 1 {
		t.Fatalf("more than the status in the console directory: %v", ents)
	}
	for _, bad := range []string{"POSSESSIO_VERSION=<b>x</b>\n", "XPOSSESSIO_VERSION=1\n", ""} {
		if err := os.WriteFile(cfg.ReleaseEnv, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if v := releaseVersion(cfg.ReleaseEnv); v != "" {
			t.Fatalf("version %q from %q", v, bad)
		}
	}
}
