// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/console/traffic"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/l7"
)

// BK-CO43: the screen shows the gate's own reading of the block, whether the challenge acts now, and counts only
// challenge reasons of the decision log.
func TestChallengeView(t *testing.T) {
	r := newRig(t, "")
	if res := r.do("GET", "/api/challenge", nil, nil, nil); res.code != 401 {
		t.Fatalf("no session: %d", res.code)
	}
	c := r.enroll(softauthn.New("localhost", origin), "operator")
	type view struct {
		Configured bool               `json:"configured"`
		Acting     string             `json:"acting"`
		Error      string             `json:"error"`
		Settings   *challengeSettings `json:"settings"`
		Reasons    map[string]int     `json:"reasons"`
	}
	get := func() view {
		t.Helper()
		var v view
		if res := r.do("GET", "/api/challenge", nil, c, nil); res.code != 200 || json.Unmarshal(res.body, &v) != nil {
			t.Fatalf("%d %s", res.code, res.body)
		}
		return v
	}
	r.srv.cfg.GateConfig = ""
	if v := get(); v.Configured || v.Settings != nil || v.Acting != "unknown" {
		t.Fatalf("not configured: %+v", v)
	}
	dir := t.TempDir()
	r.srv.cfg.GateConfig = filepath.Join(dir, "gate.json")
	put := func(text string) {
		t.Helper()
		if err := os.WriteFile(r.srv.cfg.GateConfig, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// No block: the gate's default is the native challenge, only under attack; with no posture to read, not known.
	put(`{"routes":[]}`)
	v := get()
	if v.Acting != "unknown" || v.Settings == nil || v.Settings.Provider != "native" || v.Settings.When != "under-attack" || v.Settings.PassSeconds != 600 || v.Settings.Score != "monitor" {
		t.Fatalf("default: %+v %+v", v, v.Settings)
	}
	r.srv.cfg.PostureRoot = t.TempDir()
	posture := func(value string) {
		t.Helper()
		p := filepath.Join(append([]string{r.srv.cfg.PostureRoot, "current", "envoy"}, strings.Split(l7.ParanoiaKey, ".")...)...)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	posture("0")
	if v := get(); v.Acting != "no" {
		t.Fatalf("normal: %s", v.Acting)
	}
	posture("100")
	if v := get(); v.Acting != "yes" {
		t.Fatalf("under attack: %s", v.Acting)
	}
	posture("0")
	put(`{"routes":[],"challenge":{"when":"always","provider":"turnstile","turnstile":{"siteKey":"public-key"}}}`)
	if v := get(); v.Acting != "yes" || v.Settings.Provider != "turnstile" || !v.Settings.HostnameMissing {
		t.Fatalf("always: %+v %+v", v, v.Settings)
	}
	put(`{"routes":[],"challenge":{"when":"never"}}`)
	if v := get(); v.Error != "unreadable" || v.Settings != nil {
		t.Fatalf("invalid block: %+v", v)
	}

	var buf bytes.Buffer
	l := gate.NewJSONDecisionLog(&buf, 16, "genesis")
	for _, reason := range []string{"challenge.REQUIRED", "challenge.REQUIRED", "challenge.WEAK", "proof.MISSING"} {
		l.Record(gate.DecisionRecord{At: r.srv.cfg.Now(), Method: "GET", Route: "a", Mode: "enforce", Decision: "challenge", Status: 429, Reason: reason})
	}
	l.Close()
	r.srv.cfg.Traffic = traffic.New(true, false)
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		r.srv.cfg.Traffic.GateLine(line)
	}
	if v := get(); len(v.Reasons) != 2 || v.Reasons["REQUIRED"] != 2 || v.Reasons["WEAK"] != 1 {
		t.Fatalf("reasons %v", v.Reasons)
	}
}
