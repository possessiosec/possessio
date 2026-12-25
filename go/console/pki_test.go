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

// BK-CO37: the screen warns before a certificate ends, says when it did, and shows nothing it did not read.
func TestPKIView(t *testing.T) {
	r := newRig(t, "")
	if res := r.do("GET", "/api/pki", nil, nil, nil); res.code != 401 {
		t.Fatalf("no session: %d", res.code)
	}
	c := r.enroll(softauthn.New("localhost", origin), "operator")
	type view struct {
		Certificates []certView `json:"certificates"`
		DeviceCA     bool       `json:"device_ca"`
		ReadAt       string     `json:"read_at"`
	}
	get := func() view {
		t.Helper()
		var v view
		if res := r.do("GET", "/api/pki", nil, c, nil); res.code != 200 || json.Unmarshal(res.body, &v) != nil {
			t.Fatalf("%d %s", res.code, res.body)
		}
		return v
	}
	if v := get(); len(v.Certificates) != 0 || v.ReadAt != "" || v.DeviceCA {
		t.Fatalf("nothing to read: %+v", v)
	}
	r.srv.cfg.SupportSpool = t.TempDir()
	now := r.srv.cfg.Now().UTC()
	ts := now.Format(time.RFC3339)
	end := func(days int) string {
		return `not_after="` + now.Add(time.Duration(days)*24*time.Hour+time.Hour).Format("Jan _2 15:04:05 2006 GMT") + `"`
	}
	text := ts + " certificate name=internal-ca kind=ca self_signed=no " + end(89) + "\n" +
		ts + " certificate name=devices-ca kind=ca self_signed=no " + end(1800) + "\n" +
		ts + " certificate name=edge-public kind=public self_signed=yes " + end(31) + "\n" +
		ts + " certificate name=gate kind=service self_signed=no " + end(26) + "\n" +
		ts + " certificate name=waf kind=service self_signed=no " + end(25) + "\n" +
		ts + " certificate name=redis kind=service self_signed=no " + end(-1) + "\n" +
		ts + " certificate name=vault kind=service unreadable\n" +
		ts + ` certificate name=../x kind=service self_signed=no not_after="x"` + "\n"
	if err := os.WriteFile(filepath.Join(r.srv.cfg.SupportSpool, certsFile), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	v := get()
	want := map[string]string{"internal-ca": "soon", "devices-ca": "ok", "edge-public": "ok", "gate": "ok", "waf": "soon", "redis": "expired", "vault": "unreadable"}
	if len(v.Certificates) != len(want) || !v.DeviceCA || v.ReadAt != ts {
		t.Fatalf("%+v", v)
	}
	for _, x := range v.Certificates {
		if x.State != want[x.Name] || x.SelfSigned != (x.Name == "edge-public") {
			t.Errorf("%+v, want %s", x, want[x.Name])
		}
	}
}
