// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/rsupport"
)

// Remote support through the console: only an admin turns it on, with the
// pasted key, a reason, an allowed duration and the AI acknowledgement; an
// approver only watches; every step is in the trail; the live feed and the
// end reach the console (BK-RSUP01..RSUP04, BK-RSUP08, BK-RSUP11, BK-RSUP13, ST-1071,
// ST-1072, ST-1073, ST-1074).
func TestRemoteSupportConsole(t *testing.T) {
	r := newRig(t, "")
	admin := r.enroll(softauthn.New("localhost", origin), "operador")

	if res := r.do("GET", "/api/remote-support", nil, admin, nil); res.code != 200 || !strings.Contains(string(res.body), `"configured":false`) {
		t.Fatalf("not configured: %d %s", res.code, res.body)
	}
	if res := r.do("POST", "/api/remote-support/start", map[string]any{}, admin, nil); res.code != 503 {
		t.Fatalf("start without bridge: %d", res.code)
	}

	sockDir, err := os.MkdirTemp("/tmp", "rs") // short path: Unix sockets have a small limit
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	b, err := rsupport.New(rsupport.Config{StateDir: filepath.Join(sockDir, "state"), System: &rsupport.CurrentSystem{}, HeartbeatTimeout: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(sockDir, "b.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: b.ControlHandler(), ReadHeaderTimeout: time.Second}
	go func() { _ = hs.Serve(ln) }()
	defer func() { _ = hs.Close() }()
	defer func() { _ = b.Stop("cleanup") }()
	r.srv.rs = newRemoteSupport(sock)

	inv := r.do("POST", "/api/enroll/invite", map[string]string{"role": "approver"}, admin, nil)
	link := field(t, inv.body, "link")
	ab := softauthn.New("localhost", origin)
	beg := r.do("POST", "/api/enroll/begin", map[string]string{"token": link[strings.Index(link, "=")+1:], "name": "ana"}, nil, nil)
	cred := ab.Create(field(t, beg.body, "publicKey", "challenge"))
	cred["ceremony"] = field(t, beg.body, "ceremony")
	approver := r.do("POST", "/api/enroll/finish", cred, nil, nil).cookie

	_, priv, _ := ed25519.GenerateKey(nil)
	signer, _ := ssh.NewSignerFromKey(priv)
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " possessio-acme-77aa01"
	start := map[string]any{"public_key": key, "reason": "checkout refused", "minutes": 60, "level": "adjust", "ai_ack": true, "ticket": "CH-100"}

	if res := r.do("POST", "/api/remote-support/start", start, approver, nil); res.code != http.StatusForbidden {
		t.Fatalf("approver started: %d", res.code)
	}
	if res := r.do("POST", "/api/remote-support/start", start, admin, map[string]string{"Origin": "https://evil.example"}); res.code != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", res.code)
	}
	noAck := map[string]any{"public_key": key, "reason": "x", "minutes": 60, "level": "full", "ai_ack": false, "ticket": "CH-100"}
	if res := r.do("POST", "/api/remote-support/start", noAck, admin, nil); res.code != 400 || field(t, res.body, "error") != "ai_ack" {
		t.Fatalf("without the AI acknowledgement: %d %s", res.code, res.body)
	}
	opts := map[string]any{"public_key": `command="/bin/sh" ` + key, "reason": "x", "minutes": 60, "level": "full", "ai_ack": true, "ticket": "CH-100"}
	if res := r.do("POST", "/api/remote-support/start", opts, admin, nil); res.code != 400 || field(t, res.body, "error") != "key" {
		t.Fatalf("key with options: %d %s", res.code, res.body)
	}
	extra := map[string]any{"public_key": key, "reason": "x", "minutes": 60, "level": "full", "ai_ack": true, "ticket": "CH-100", "shell": "/bin/sh"}
	if res := r.do("POST", "/api/remote-support/start", extra, admin, nil); res.code != 400 {
		t.Fatalf("unknown member: %d", res.code)
	}
	long := map[string]any{"public_key": key, "reason": "x", "minutes": 600, "level": "full", "ai_ack": true, "ticket": "CH-100"}
	if res := r.do("POST", "/api/remote-support/start", long, admin, nil); res.code != 400 || field(t, res.body, "error") != "minutes" {
		t.Fatalf("10 hours: %d %s", res.code, res.body)
	}
	res := r.do("POST", "/api/remote-support/start", start, admin, nil)
	if res.code != 200 {
		t.Fatalf("start %d %s", res.code, res.body)
	}
	var info rsupport.SessionInfo
	_ = json.Unmarshal(res.body, &info)
	if info.SID != "acme-77aa01" || !strings.HasPrefix(info.Access, "possessio-support connect ") || !strings.Contains(info.Access, "--session acme-77aa01") {
		t.Fatalf("info %+v", info)
	}
	view := r.do("GET", "/api/remote-support", nil, approver, nil)
	if !strings.Contains(string(view.body), `"active":true`) || !strings.Contains(string(view.body), `"admin":false`) {
		t.Fatalf("approver view: %s", view.body)
	}
	if c := r.do("POST", "/api/remote-support/stop", map[string]any{}, approver, nil).code; c != http.StatusForbidden {
		t.Fatalf("approver stopped: %d", c)
	}
	if c := r.do("POST", "/api/remote-support/level", map[string]string{"level": "full"}, admin, nil).code; c != 200 {
		t.Fatalf("raise level: %d", c)
	}
	if c := r.do("POST", "/api/remote-support/extend", map[string]any{}, admin, nil).code; c != 200 {
		t.Fatalf("extend: %d", c)
	}
	ev := r.do("GET", "/api/remote-support/events?since=0", nil, approver, nil)
	if ev.code != 200 || !strings.Contains(string(ev.body), "level full by operador") {
		t.Fatalf("events: %d %s", ev.code, ev.body)
	}
	if c := r.do("POST", "/api/remote-support/decide", map[string]any{"id": 1, "decision": "root_forever"}, admin, nil).code; c != 400 {
		t.Fatalf("unknown decision: %d", c)
	}
	if c := r.do("POST", "/api/remote-support/decide", map[string]any{"id": 1, "decision": "elevate_15m"}, approver, nil).code; c != http.StatusForbidden {
		t.Fatalf("approver decided: %d", c)
	}
	if c := r.do("POST", "/api/remote-support/revoke", map[string]any{}, approver, nil).code; c != http.StatusForbidden {
		t.Fatalf("approver revoked: %d", c)
	}
	if res := r.do("POST", "/api/remote-support/revoke", map[string]any{}, admin, nil); res.code != 404 || field(t, res.body, "error") != "not_elevated" {
		t.Fatalf("revoke without elevation: %d %s", res.code, res.body)
	}
	r.srv.rsBeat()
	if c := r.do("POST", "/api/remote-support/stop", map[string]any{}, admin, nil).code; c != 200 {
		t.Fatalf("stop: %d", c)
	}
	trail := r.log.String()
	for _, want := range []string{`"event":"remote_support.start","operator":"ana","reason":"not_admin","result":"refused"`,
		`"event":"remote_support.start","operator":"operador","reason":"sid=acme-77aa01`, `"event":"remote_support.level"`,
		`"event":"remote_support.extend"`, `"event":"remote_support.revoke","operator":"operador","reason":"not_elevated","result":"refused"`, `"event":"remote_support.stop","operator":"operador"`, `"event":"remote_support.ended","operator":"operador"`, "reason=stopped"} {
		if !strings.Contains(trail, want) {
			t.Errorf("trail lacks %s", want)
		}
	}
	if v := r.do("GET", "/api/remote-support", nil, admin, nil); !strings.Contains(string(v.body), `"end_reason":"stopped"`) {
		t.Fatalf("history: %s", v.body)
	}
	// the recordings folder goes into the support package
	r.srv.cfg.RemoteSupportDir = filepath.Join(sockDir, "state")
	found := false
	for _, s := range r.srv.supportSources() {
		found = found || s.Name == "auditoria/suporte-remoto"
	}
	if !found {
		t.Fatal("recordings not in the support package")
	}
}

// A console só chama na ponte os pontos que conhece; um caminho de fora é recusado antes de qualquer conexão.
func TestRemoteSupportCallsOnlyKnownBridgePaths(t *testing.T) {
	rs := newRemoteSupport(filepath.Join(t.TempDir(), "absent.sock"))
	for _, p := range []string{"/v1/status/../../admin", "/v1/statusx", "//evil.example/v1/status", "/v1/events?since=1", ""} {
		if _, err := rs.call(http.MethodGet, p, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "unknown bridge path") {
			t.Errorf("%q: %v", p, err)
		}
	}
	// um caminho conhecido chega a discar (e falha só porque a ponte não existe)
	if _, err := rs.call(http.MethodGet, "/v1/status", url.Values{"x": {"1"}}, nil, nil); err == nil || strings.Contains(err.Error(), "unknown bridge path") {
		t.Fatalf("caminho conhecido: %v", err)
	}
}
