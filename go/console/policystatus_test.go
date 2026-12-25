// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
)

// BK-CO39: the screen names the source of the policy, tells an observation about to end from one that ended, and does
// not pass the gate configuration off as an unreadable bundle.
func TestPolicyStatus(t *testing.T) {
	r := newRig(t, "")
	if res := r.do("GET", "/api/policy/status", nil, nil, nil); res.code != 401 {
		t.Fatalf("no session: %d", res.code)
	}
	c := r.enroll(softauthn.New("localhost", origin), "operator")
	type view struct {
		Source string        `json:"source"`
		Bundle *bundleStatus `json:"bundle"`
		Routes []policyRoute `json:"routes"`
	}
	get := func() view {
		t.Helper()
		var v view
		if res := r.do("GET", "/api/policy/status", nil, c, nil); res.code != 200 || json.Unmarshal(res.body, &v) != nil {
			t.Fatalf("%d %s", res.code, res.body)
		}
		return v
	}
	r.srv.cfg.GateConfig = ""
	if v := get(); v.Source != "none" || v.Bundle != nil || len(v.Routes) != 0 {
		t.Fatalf("nothing: %+v", v)
	}
	now := r.srv.cfg.Now().UTC()
	in := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	day := 24 * time.Hour
	routes := fmt.Sprintf(`[{"id":"a","match":"/a/**","require":"dpop"},
{"id":"b","match":"/b/**","require":"dpop","mode":"monitor","owner":"o@example.com","setAt":%q,"expiresAt":%q},
{"id":"c","match":"/c/**","require":"dpop","mode":"monitor","owner":"o@example.com","setAt":%q,"expiresAt":%q},
{"id":"d","match":"/d/**","require":"dpop","mode":"monitor","owner":"o@example.com","setAt":%q,"expiresAt":%q}]`,
		in(-day), in(20*day), in(-day), in(3*day), in(-20*day), in(-time.Hour))
	dir := t.TempDir()
	put := func(name, text string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	r.srv.cfg.GateConfig = put("gate.json", `{"routes":`+routes+`}`)
	check := func(v view, source string) {
		t.Helper()
		want := []string{"enforce", "monitor", "ending", "expired"}
		if v.Source != source || len(v.Routes) != len(want) {
			t.Fatalf("%+v", v)
		}
		for i, s := range want {
			if v.Routes[i].State != s {
				t.Errorf("route %s is %s, want %s", v.Routes[i].ID, v.Routes[i].State, s)
			}
		}
	}
	v := get()
	check(v, "gate-config")
	if v.Bundle != nil {
		t.Errorf("a bundle where there is none: %+v", v.Bundle)
	}
	r.srv.cfg.SyncBundle = put("bundle.json", "{}")
	if v := get(); v.Bundle == nil || v.Bundle.Readable || v.Source != "gate-config" {
		t.Fatalf("unreadable bundle: %+v", v)
	}
	bundle := func(next time.Time) string {
		p := fmt.Sprintf(`{"version":7,"issued":%d,"nextUpdate":%d,"crl":{"revoked":["x","y"]},"policy":{"antiDowngrade":true,"routes":%s}}`, now.Unix(), next.Unix(), routes)
		return `{"payload":"` + base64.RawURLEncoding.EncodeToString([]byte(p)) + `"}`
	}
	put("bundle.json", bundle(now.Add(day)))
	v = get()
	check(v, "bundle")
	if b := v.Bundle; b == nil || !b.Readable || b.Version != 7 || b.Revoked != 2 || b.Expired || b.NextUpdate != in(day) {
		t.Fatalf("bundle: %+v", v.Bundle)
	}
	// Without -sync-trust the console has no trust root: even a bundle that reads well is shown as not verified, never as checked.
	if res := r.do("GET", "/api/policy/status", nil, c, nil); v.Bundle.Verified || !strings.Contains(string(res.body), `"verified":false,"verify_reason":"no_trust"`) {
		t.Fatalf("a bundle passed off as verified: %s", res.body)
	}
	put("bundle.json", bundle(now))
	if v := get(); !v.Bundle.Expired {
		t.Error("an expired bundle is shown as in date")
	}
}
