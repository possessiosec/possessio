// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
)

// BK-CO36: the installation screen reads the state the server wrote, says when it is old and never guesses.
func TestInstallView(t *testing.T) {
	r := newRig(t, "")
	if res := r.do("GET", "/api/install", nil, nil, nil); res.code != 401 {
		t.Fatalf("no session: %d", res.code)
	}
	c := r.enroll(softauthn.New("localhost", origin), "operator")
	type view struct {
		Version    string           `json:"version"`
		Containers []containerState `json:"containers"`
		Optional   []optionalPart   `json:"optional"`
		ReadAt     string           `json:"read_at"`
		Stale      bool             `json:"stale"`
	}
	get := func() view {
		t.Helper()
		var v view
		if res := r.do("GET", "/api/install", nil, c, nil); res.code != 200 || json.Unmarshal(res.body, &v) != nil {
			t.Fatalf("%d %s", res.code, res.body)
		}
		return v
	}
	if v := get(); v.ReadAt != "" || len(v.Containers) != 0 {
		t.Fatalf("nothing to read: %+v", v)
	}
	r.srv.cfg.SuiteVersion, r.srv.cfg.SupportSpool = "v9.9.9", t.TempDir()
	at := r.srv.cfg.Now().UTC().Truncate(time.Second)
	ts := at.Format(time.RFC3339)
	text := ts + ` possessio-waf-1 status="Up 2 hours (unhealthy)" image=registry.example.com/possessio/waf@sha256:aa` + "\n" +
		ts + ` possessio-gate-1 status="Up 2 hours (healthy)" image=registry.example.com/possessio/gate@sha256:bb` + "\n" +
		ts + ` possessio-csp-1 status="Restarting (1) 4 seconds ago" image=x` + "\n" +
		ts + ` possessio-enroll-1 status="Up 1 minute" image=x` + "\n" +
		`not a state line status="Up"` + "\n"
	if err := os.WriteFile(filepath.Join(r.srv.cfg.SupportSpool, stateFile), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	v := get()
	if v.Version != "v9.9.9" || v.Stale || v.ReadAt != ts || len(v.Containers) != 4 {
		t.Fatalf("%+v", v)
	}
	want := map[string]bool{"possessio-csp-1": false, "possessio-enroll-1": true, "possessio-gate-1": true, "possessio-waf-1": false}
	for _, k := range v.Containers {
		if k.Healthy != want[k.Name] {
			t.Errorf("%s healthy=%v", k.Name, k.Healthy)
		}
	}
	for _, o := range v.Optional {
		if o.On != (o.ID == "devices") {
			t.Errorf("%s on=%v", o.ID, o.On)
		}
	}
	r.clk.add(spoolStale + time.Minute)
	if v := get(); !v.Stale {
		t.Error("an old copy is shown as current")
	}
}
