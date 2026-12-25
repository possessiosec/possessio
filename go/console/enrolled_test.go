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

// BK-CO38: off, on and not known are different answers, and a malformed line shows nothing.
func TestEnrolledView(t *testing.T) {
	r := newRig(t, "")
	if res := r.do("GET", "/api/devices", nil, nil, nil); res.code != 401 {
		t.Fatalf("no session: %d", res.code)
	}
	c := r.enroll(softauthn.New("localhost", origin), "operator")
	type view struct {
		Enrollment string        `json:"enrollment"`
		States     []deviceState `json:"states"`
		Events     []deviceEvent `json:"events"`
		ReadAt     string        `json:"read_at"`
		Command    string        `json:"device_command"`
	}
	get := func() view {
		t.Helper()
		var v view
		if res := r.do("GET", "/api/devices", nil, c, nil); res.code != 200 || json.Unmarshal(res.body, &v) != nil {
			t.Fatalf("%d %s", res.code, res.body)
		}
		return v
	}
	if v := get(); v.Enrollment != "unknown" {
		t.Fatalf("%+v", v)
	}
	r.srv.cfg.SupportSpool = t.TempDir()
	put := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(r.srv.cfg.SupportSpool, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ts := r.srv.cfg.Now().UTC().Format(time.RFC3339)
	put(devicesFile, ts+" registry read\n"+ts+" devices state=active count=12 new_7d=2\n"+ts+" devices state=revoked count=1 new_7d=0\n"+
		ts+" device_event at=2026-11-29T10:00:00Z action=enroll device=5f2c\n"+ts+" device_event at=2026-11-29T10:00:00Z action=enroll device=a b\n"+
		ts+" devices state=other count=1 new_7d=0\n")
	put(stateFile, ts+` possessio-gate-1 status="Up 1 hour" image=x`+"\n")
	if v := get(); v.Enrollment != "off" || len(v.States) != 0 { // an old file of a part turned off is not shown
		t.Fatalf("off: %+v", v)
	}
	put(stateFile, ts+` possessio-enroll-1 status="Up 1 hour" image=x`+"\n")
	v := get()
	if v.Enrollment != "on" || v.ReadAt != ts || len(v.States) != 2 || v.States[0] != (deviceState{"active", 12, 2}) ||
		len(v.Events) != 1 || v.Events[0] != (deviceEvent{"2026-11-29T10:00:00Z", "enroll", "5f2c"}) {
		t.Fatalf("on: %+v", v)
	}
	// BK-CO47: the command is shown, never run; there is no route that changes a device
	if v.Command != "sudo /opt/possessio/current/deploy/container/devices.sh" {
		t.Fatalf("command: %q", v.Command)
	}
	for _, a := range []string{"revoke", "suspend", "resume"} {
		if res := r.do("POST", "/api/devices/Zk3v9Qp_7sT1aBcD2eF4g/"+a, nil, c, nil); res.code != 404 {
			t.Errorf("%s: %d", a, res.code)
		}
	}
}
