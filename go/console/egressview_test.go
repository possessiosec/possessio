// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/egress"
)

type egressOut struct {
	Configured       bool
	State, Alarm     string
	TurnOn           string `json:"turn_on"`
	Apps             []egressApp
	Events           []egress.Event
	EventsUnreadable bool `json:"events_unreadable"`
}

// BK-CO49, ST-1274: the screen shows what the service wrote, tells a stopped service from a quiet one, and only offers commands
// for names it can vouch for.
func TestEgressView(t *testing.T) {
	if _, err := egress.Prepare([]byte(egressExample), "shop", "https://gate.internal", "https://shop.example.com"); err != nil {
		t.Fatalf("the example on the screen is refused by the service: %v", err)
	}
	r, ck := newAppsRig(t)
	get := func() (o egressOut) {
		t.Helper()
		if res := r.do(http.MethodGet, "/api/egress", nil, ck, nil); res.code != http.StatusOK || json.Unmarshal(res.body, &o) != nil {
			t.Fatalf("%d %s", res.code, res.body)
		}
		return o
	}
	if o := get(); o.Configured || !strings.HasSuffix(o.TurnOn, "egress.sh on") {
		t.Fatalf("off: %+v", o)
	}
	d := t.TempDir()
	r.srv.cfg.EgressDir = d
	if o := get(); o.State != "waiting" || len(o.Apps) != 0 || o.Events == nil {
		t.Fatalf("no file yet: %+v", o)
	}
	put := func(name, s string) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := r.srv.cfg.Now().UTC()
	status := func(at time.Time) string {
		b, err := json.Marshal(egress.Status{At: at, Apps: []egress.AppStatus{
			{App: "shop", Canary: egress.ModeMonitor, OwnerField: egress.ModeMonitor, Counts: egress.Counts{Responses: 9, WouldBlock: map[string]uint64{"cross_account": 2}}},
			{App: "api", Canary: egress.ModeEnforce, OwnerField: egress.ModeEnforce},
			{App: "x; reboot"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	put("status.json", status(now))
	var log strings.Builder
	for i := range 60 {
		fmt.Fprintf(&log, `{"t":%q,"app":"shop","route":"conta","relation":"cross_account","outcome":"would_block","tx":"%d"}`+"\n", now.Format(time.RFC3339), i)
	}
	put("egress.jsonl", log.String()+"not json\n")
	o := get()
	if o.State != "ok" || len(o.Apps) != 2 || o.Apps[0].Counts.WouldBlock["cross_account"] != 2 || o.Apps[0].Enforces || !o.Apps[1].Enforces {
		t.Fatalf("%+v", o)
	}
	if !strings.HasSuffix(o.Apps[0].Promote, "egress.sh promote shop") || o.Apps[0].Demote != "" || o.Apps[1].Promote != "" || !strings.HasSuffix(o.Apps[1].Demote, "demote api") {
		t.Fatalf("commands: %+v", o.Apps)
	}
	if len(o.Events) != egressRecent || o.Events[0].Tx != "59" {
		t.Fatalf("events: %d, first %+v", len(o.Events), o.Events[0])
	}
	put("status.json", status(now.Add(-2*time.Minute)))
	if o = get(); o.State != "stale" || len(o.Apps) != 2 {
		t.Fatalf("stopped service: %+v", o)
	}
	put("status.json", "{")
	if o = get(); o.State != "unreadable" || len(o.Apps) != 0 {
		t.Fatalf("damaged: %+v", o)
	}
	if res := r.do(http.MethodGet, "/api/egress", nil, nil, nil); res.code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", res.code)
	}
}
