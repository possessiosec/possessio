// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/console/traffic"
)

type promoteOut struct {
	Command     string `json:"command"`
	Rollback    string `json:"rollback"`
	WouldRefuse int    `json:"would_refuse"`
	Requests    int    `json:"requests"`
	Error       string `json:"error"`
	// OwnerPlaceholder is set when the demote command needs the admin's e-mail.
	OwnerPlaceholder string `json:"owner_placeholder"`
}

func promote(t *testing.T, r *rig, ck *http.Cookie, target, name, to string) (int, promoteOut) {
	t.Helper()
	res := r.do("POST", "/api/promote/preview", map[string]string{"target": target, "name": name, "to": to}, ck, nil)
	var out promoteOut
	if err := json.Unmarshal(res.body, &out); err != nil {
		t.Fatalf("%v %s", err, res.body)
	}
	return res.code, out
}

// BK-CO35, ST-1195: the console hands over the command and the way back, says what enforce would refuse, and writes nothing.
func TestPromoteNowPreparesTheCommand(t *testing.T) {
	r, ck := newAppsRig(t)
	st := traffic.New(true, true)
	st.GateLine(`{"v":1,"seq":1,"ts":"2026-12-01T11:00:00Z","route":"dvwa","mode":"monitor","decision":"monitor-allow","status":200,"reason":"dpop.MISSING"}`)
	r.srv.cfg.Traffic = st
	before, err := os.ReadFile(filepath.Join(r.dir, "apps.env"))
	if err != nil {
		t.Fatal(err)
	}
	const dir = "sudo /opt/possessio/current/deploy/container/"
	code, out := promote(t, r, ck, "app", "dvwa", "enforce")
	if code != 200 || out.Command != dir+"apps.sh promote dvwa" || out.Rollback != dir+"apps.sh undo" || out.WouldRefuse != 1 || out.Requests != 1 {
		t.Fatalf("%d %+v", code, out)
	}
	// api has no owner: the command carries a placeholder the admin replaces, never the operator's e-mail.
	if code, out = promote(t, r, ck, "app", "api", "monitor"); code != 200 || out.Command != dir+"apps.sh demote api --owner '<seu-e-mail>'" ||
		out.Rollback != dir+"apps.sh undo" || out.OwnerPlaceholder != "<seu-e-mail>" || strings.Contains(out.Command, "ana") {
		t.Fatalf("%d %+v", code, out)
	}
	// dvwa keeps its owner: no placeholder.
	if code, out = promote(t, r, ck, "app", "dvwa", "monitor"); code != 200 || out.Command != dir+"apps.sh demote dvwa" || out.OwnerPlaceholder != "" {
		t.Fatalf("%d %+v", code, out)
	}
	if code, out = promote(t, r, ck, "waf", "", "enforce"); code != 200 || out.Command != dir+"waf-promote.sh now" || out.Rollback != dir+"waf-promote.sh undo" {
		t.Fatalf("%d %+v", code, out)
	}
	if code, out = promote(t, r, ck, "waf", "", "monitor"); code != 200 || out.Command != dir+"waf-promote.sh demote" || out.Rollback != dir+"waf-promote.sh undo" {
		t.Fatalf("%d %+v", code, out)
	}
	after, err := os.ReadFile(filepath.Join(r.dir, "apps.env"))
	if err != nil || string(after) != string(before) {
		t.Fatalf("the console changed apps.env: %v", err)
	}
	// The commands exist in the scripts of the package.
	for f, want := range map[string]string{"apps.sh": "promote|demote)", "waf-promote.sh": "now:|"} { // and undo, below
		b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "container", filepath.Base(f)))
		if err != nil || !strings.Contains(string(b), want) {
			t.Fatalf("%s has no such command: %v", f, err)
		}
	}
	for f, want := range map[string]string{"apps.sh": "\n  undo) ", "waf-promote.sh": "|undo:|"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "container", filepath.Base(f)))
		if err != nil || !strings.Contains(string(b), want) {
			t.Fatalf("%s has no undo: %v", f, err)
		}
	}
}

func TestPromoteNowRefuses(t *testing.T) {
	r, ck := newAppsRig(t)
	for _, c := range []struct {
		target, name, to string
		code             int
	}{
		{"app", "ghost", "enforce", http.StatusNotFound},
		{"app", "dvwa; id", "enforce", http.StatusNotFound},
		{"app", "dvwa", "off", http.StatusBadRequest},
		{"edge", "dvwa", "enforce", http.StatusBadRequest},
	} {
		if code, out := promote(t, r, ck, c.target, c.name, c.to); code != c.code || out.Command != "" {
			t.Errorf("%+v: %d %+v", c, code, out)
		}
	}
	r.srv.ops.mu.Lock()
	r.srv.ops.list[0].Role = RoleApprover
	r.srv.ops.mu.Unlock()
	if code, out := promote(t, r, ck, "waf", "", "enforce"); code != http.StatusForbidden || out.Error != "not_admin" {
		t.Errorf("approver: %d %+v", code, out)
	}
}
