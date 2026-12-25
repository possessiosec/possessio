// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/websocket"
)

type testKey struct {
	signer ssh.Signer
	line   string
}

func newKey(t *testing.T, comment string) testKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	if comment != "" {
		line += " " + comment
	}
	return testKey{signer: s, line: line}
}

func newBridge(t *testing.T, mut func(*Config)) (*Bridge, *CurrentSystem) {
	t.Helper()
	sys := &CurrentSystem{}
	cfg := Config{StateDir: t.TempDir(), System: sys, HeartbeatTimeout: time.Hour, ApprovalTimeout: 10 * time.Second}
	if mut != nil {
		mut(&cfg)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Stop("test-cleanup"); b.waitEnded() })
	return b, sys
}

// dial opens the WebSocket at url and an SSH client over it, checking the
// host key fingerprint the console showed.
func dial(url string, k testKey, hostFP, user string) (*ssh.Client, error) {
	wsURL := "ws" + strings.TrimPrefix(url, "http")
	cfg, err := websocket.NewConfig(wsURL, "http://localhost/")
	if err != nil {
		return nil, err
	}
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		return nil, err
	}
	ws.PayloadType = websocket.BinaryFrame
	cc, chans, reqs, err := ssh.NewClientConn(ws, "possessio", &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(k.signer)}, Timeout: 10 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != hostFP {
				return errors.New("host key mismatch")
			}
			return nil
		},
	})
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	return ssh.NewClient(cc, chans, reqs), nil
}

func runCmd(t *testing.T, c *ssh.Client, cmd string) (string, string, int) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var out, errb bytes.Buffer
	s.Stdout, s.Stderr = &out, &errb
	err = s.Run(cmd)
	code := 0
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitStatus()
	} else if err != nil {
		code = -1
	}
	return out.String(), errb.String(), code
}

func startSession(t *testing.T, b *Bridge, k testKey, level string) SessionInfo {
	t.Helper()
	info, err := b.Start(StartRequest{PublicKey: k.line, Reason: "gate refuses checkout", Minutes: 60, Level: level, Operator: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func recording(t *testing.T, b *Bridge, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(b.cfg.StateDir, "recordings", filepath.Base(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Only one ssh-ed25519 key on one line, without options; the session id comes
// from the comment possessio-<sid> (BK-RSUP02, ST-1062).
func TestParseKey(t *testing.T) {
	k := newKey(t, "possessio-acme-3f9a1c")
	if _, sid, err := ParseKey(k.line); err != nil || sid != "acme-3f9a1c" {
		t.Fatalf("good key: sid=%q err=%v", sid, err)
	}
	bad := []string{
		"", `command="sh" ` + k.line, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ test", k.line + "\n" + k.line,
		"ssh-ed25519 AAAAnotbase64 possessio-x", strings.Replace(k.line, "ssh-ed25519", "ecdsa-sha2-nistp256", 1),
		"from=\"1.2.3.4\" " + k.line, k.line + " extra words",
	}
	for _, l := range bad {
		if _, _, err := ParseKey(l); err == nil {
			t.Errorf("accepted %q", l)
		}
	}
	if _, sid, _ := ParseKey(newKey(t, "laptop").line); sid != "" {
		t.Errorf("sid from a foreign comment: %q", sid)
	}
}

// Full level: the key works through the secret path, every command and its
// output are in the recording, the live ring shows them, and the recording is
// signed when the session ends (BK-RSUP01, BK-RSUP07..09, ST-1060, ST-1066, ST-1067).
func TestSessionRecordsAndSigns(t *testing.T) {
	b, sys := newBridge(t, nil)
	k := newKey(t, "possessio-acme-0001")
	info := startSession(t, b, k, LevelFull)
	if info.SID != "acme-0001" || !strings.HasPrefix(info.Access, "possessio-support connect "+info.URL) || !strings.Contains(info.Access, info.HostKey) {
		t.Fatalf("info %+v", info)
	}
	if sys.Level() != LevelFull {
		t.Fatalf("account level %q", sys.Level())
	}
	c, err := dial(info.URL, k, info.HostKey, Account)
	if err != nil {
		t.Fatal(err)
	}
	out, _, code := runCmd(t, c, "echo possessio-$((40+2))")
	if out != "possessio-42\n" || code != 0 {
		t.Fatalf("out=%q code=%d", out, code)
	}
	_, _, code = runCmd(t, c, "exit 7")
	if code != 7 {
		t.Fatalf("exit status %d", code)
	}
	evs, _ := b.Events(0)
	var kinds []string
	for _, e := range evs {
		kinds = append(kinds, e.Kind+":"+e.Text)
	}
	joined := strings.Join(kinds, "\n")
	for _, want := range []string{"cmd:echo possessio-$((40+2))", "out:possessio-42", "exit:status 7"} {
		if !strings.Contains(joined, want) {
			t.Errorf("live events lack %q:\n%s", want, joined)
		}
	}
	_ = c.Close()
	if err := b.Stop("ana"); err != nil {
		t.Fatal(err)
	}
	cast := recording(t, b, info.Recording)
	for _, want := range []string{`"version":2`, "cmd: echo possessio-$((40+2))", "possessio-42", "end reason=stopped by=ana"} {
		if !strings.Contains(cast, want) {
			t.Errorf("recording lacks %q", want)
		}
	}
	path := filepath.Join(b.cfg.StateDir, "recordings", info.Recording)
	if err := VerifyFile(path, b.PublicKey()); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if err := os.WriteFile(path, []byte(cast+"[0,\"o\",\"forged\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if VerifyFile(path, b.PublicKey()) == nil {
		t.Fatal("a changed recording verified")
	}
	h := b.History(5)
	if len(h) != 1 || h[0].EndReason != "stopped" || h[0].Commands != 2 || h[0].SHA256 == "" || h[0].Cleanup != "ok" || sys.Removed() < 2 {
		t.Fatalf("history %+v removed=%d", h, sys.Removed())
	}
}

// A wrong path, a wrong key, a wrong user and a wrong host key are all refused
// (BK-RSUP05, ST-1061, ST-1062, ST-1063).
func TestRefusals(t *testing.T) {
	b, _ := newBridge(t, nil)
	k := newKey(t, "possessio-acme-0002")
	info := startSession(t, b, k, LevelFull)
	base := info.URL[:strings.LastIndex(info.URL, "/s/")]
	resp, err := http.Get(base + "/s/" + strings.Repeat("A", 22))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("wrong path: %d", resp.StatusCode)
	}
	if _, err := dial(base+"/s/wrong", k, info.HostKey, Account); err == nil {
		t.Fatal("wrong path connected")
	}
	if _, err := dial(info.URL, newKey(t, ""), info.HostKey, Account); err == nil {
		t.Fatal("wrong key connected")
	}
	if _, err := dial(info.URL, k, info.HostKey, "root"); err == nil {
		t.Fatal("wrong user connected")
	}
	if _, err := dial(info.URL, k, "SHA256:"+strings.Repeat("x", 43), Account); err == nil {
		t.Fatal("client accepted a wrong host key")
	}
	st := b.Status()
	if st.Session.BadPaths < 2 || st.Session.BadKeys < 2 {
		t.Fatalf("counters %+v", st.Session)
	}
	// port forwarding is refused
	c, err := dial(info.URL, k, info.HostKey, Account)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Fatal("port forwarding allowed")
	}
}

// Read-only refuses sudo; adjust turns sudo into a one-time request that runs
// once when approved and not when refused; the level can be raised to full
// mid-session; the sudo rule of each level (BK-RSUP04, BK-RSUP06, ST-1064, ST-1065).
func TestLevels(t *testing.T) {
	b, sys := newBridge(t, nil)
	k := newKey(t, "possessio-acme-0003")
	info := startSession(t, b, k, LevelRead)
	c, err := dial(info.URL, k, info.HostKey, Account)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	marker := filepath.Join(t.TempDir(), "approved")
	type res struct {
		out, err string
		code     int
	}
	ask := func(cmd string) chan res {
		ch := make(chan res, 1)
		go func() { o, e, x := runCmd(t, c, cmd); ch <- res{o, e, x} }()
		return ch
	}
	waitPending := func() Request {
		for i := 0; i < 200; i++ {
			if s := b.Status().Session; s != nil && len(s.Pending) == 1 {
				return s.Pending[0]
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("no pending request")
		return Request{}
	}
	// read only: sudo becomes a request; refused, nothing runs
	got := ask("sudo touch " + marker)
	r := waitPending()
	if r.Kind != "command" || r.Command != "touch "+marker {
		t.Fatalf("read request %+v", r)
	}
	if err := b.Decide(r.ID, DecideRefuse, "ana"); err != nil {
		t.Fatal(err)
	}
	if x := <-got; x.code == 0 {
		t.Fatalf("read level ran sudo: %+v", x)
	}
	if err := b.SetLevel(LevelAdjust, "ana"); err != nil || sys.Level() != LevelAdjust {
		t.Fatal(err)
	}
	got = ask("sudo touch " + marker)
	r = waitPending()
	if r.Command != "touch "+marker {
		t.Fatalf("request %+v", r)
	}
	if err := b.Decide(r.ID, DecideRefuse, "ana"); err != nil {
		t.Fatal(err)
	}
	if x := <-got; x.code == 0 || !strings.Contains(x.err, "did not approve (refuse)") {
		t.Fatalf("refused request ran: %+v", x)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("refused command ran")
	}
	got = ask("sudo touch " + marker)
	r = waitPending()
	if err := b.Decide(r.ID, DecideOnce, "ana"); err != nil {
		t.Fatal(err)
	}
	if x := <-got; x.code != 0 {
		t.Fatalf("approved request: %+v", x)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("approved command did not run")
	}
	if b.Decide(r.ID, DecideOnce, "ana") == nil {
		t.Fatal("a request was approved twice")
	}
	// possessioctl goes straight to sudo (the rule allows it), no request
	if rest, ok := sudoTarget("sudo -n possessioctl reload"); !ok || firstWord(rest) != "possessioctl" {
		t.Fatalf("sudoTarget: %q %v", rest, ok)
	}
	if rest, _ := sudoTarget("sudo -u postgres psql"); !strings.HasPrefix(rest, "sudo -u") {
		t.Fatalf("identity option not kept for review: %q", rest)
	}
	if err := b.SetLevel(LevelFull, "ana"); err != nil || sys.Level() != LevelFull || b.Status().Session.Level != LevelFull {
		t.Fatal("raise to full")
	}
	if !strings.Contains(SudoersFor(LevelFull, ""), "NOPASSWD: ALL") || !strings.Contains(SudoersFor(LevelAdjust, "/usr/local/sbin/possessioctl"), "NOPASSWD: /usr/local/sbin/possessioctl\n") || SudoersFor(LevelRead, "") != "" {
		t.Fatal("sudoers rules")
	}
}

// Ending by the button drops an open connection at once; the account is
// removed; a second session can start after (BK-RSUP12, ST-1068).
func TestStopDropsConnection(t *testing.T) {
	b, sys := newBridge(t, nil)
	k := newKey(t, "possessio-acme-0004")
	info := startSession(t, b, k, LevelFull)
	if _, err := b.Start(StartRequest{PublicKey: k.line, Reason: "x", Minutes: 30, Level: LevelFull}); !errors.Is(err, ErrActive) {
		t.Fatalf("second session: %v", err)
	}
	c, err := dial(info.URL, k, info.HostKey, Account)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := c.NewSession()
	if err := s.Start("sleep 30"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	time.Sleep(200 * time.Millisecond)
	t0 := time.Now()
	removed := sys.Removed()
	_ = b.Stop("ana")
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("sleep 30 ended cleanly after stop")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("connection still open 2 s after stop")
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
	if sys.Removed() <= removed {
		t.Fatal("account not removed")
	}
	if _, err := dial(info.URL, k, info.HostKey, Account); err == nil {
		t.Fatal("connected after the end")
	}
	if _, err := b.Start(StartRequest{PublicKey: k.line, Reason: "again", Minutes: 30, Level: LevelRead}); err != nil {
		t.Fatal(err)
	}
}

// The time limit and a silent console both end the session (BK-RSUP03,
// BK-RSUP12, ST-1069, ST-1070).
func TestExpiryAndConsoleDown(t *testing.T) {
	b, _ := newBridge(t, nil)
	k := newKey(t, "possessio-acme-0005")
	startSession(t, b, k, LevelFull)
	if _, err := b.Extend("ana"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 13; i++ { // 60 + 30*14 > 480
		_, _ = b.Extend("ana")
	}
	if _, err := b.Extend("ana"); !errors.Is(err, ErrMaxTime) {
		t.Fatalf("extended beyond 8 h: %v", err)
	}
	if st := b.Status(); st.Session.Expires.Sub(st.Session.Started) > MaxMinutes*time.Minute {
		t.Fatal("beyond 8 h")
	}
	b.mu.Lock()
	b.s.timer.Reset(10 * time.Millisecond)
	b.mu.Unlock()
	waitEnd(t, b)
	if h := b.History(1); h[0].EndReason != "expired" {
		t.Fatalf("history %+v", h)
	}
	for _, bad := range []StartRequest{{PublicKey: k.line, Reason: "x", Minutes: 45, Level: LevelFull}, {PublicKey: k.line, Reason: "x", Minutes: 600, Level: LevelFull},
		{PublicKey: k.line, Reason: "", Minutes: 30, Level: LevelFull}, {PublicKey: k.line, Reason: "x", Minutes: 30, Level: "root"}} {
		if _, err := b.Start(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}

	b2, _ := newBridge(t, func(c *Config) { c.HeartbeatTimeout = 1500 * time.Millisecond })
	startSession(t, b2, k, LevelFull)
	_, _ = b2.Heartbeat()
	waitEnd(t, b2)
	if h := b2.History(1); h[0].EndReason != "console_down" {
		t.Fatalf("history %+v", h)
	}
}

func waitEnd(t *testing.T, b *Bridge) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if !b.Status().Active && len(b.History(1)) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("session did not end")
}

// When the recording cannot be written, the command does not run and the
// session ends (BK-RSUP07, ST-1066).
func TestRecordingFailureStopsCommands(t *testing.T) {
	b, _ := newBridge(t, nil)
	k := newKey(t, "possessio-acme-0006")
	info := startSession(t, b, k, LevelFull)
	c, err := dial(info.URL, k, info.HostKey, Account)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	marker := filepath.Join(t.TempDir(), "ran")
	fail := func() error { return errors.New("disk full") }
	failWrite.Store(&fail)
	defer failWrite.Store(nil)
	_, errOut, code := runCmd(t, c, "touch "+marker)
	failWrite.Store(nil)
	if code == 0 || !strings.Contains(errOut, "recording failed") {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("command ran without a recording")
	}
	waitEnd(t, b)
	if h := b.History(1); h[0].EndReason != "recording_failed" {
		t.Fatalf("history %+v", h)
	}
}

// The control API reads bodies strictly and maps errors (BK-RSUP11).
func TestControlAPI(t *testing.T) {
	b, _ := newBridge(t, nil)
	srv := httptest.NewServer(b.ControlHandler())
	defer srv.Close()
	post := func(path, body string) (int, map[string]any) {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	k := newKey(t, "possessio-acme-0007")
	if c, m := post("/v1/start", `{"public_key":"x","reason":"r","minutes":30,"level":"full","shell":"/bin/sh"}`); c != 400 || m["error"] != "body" {
		t.Fatalf("unknown member: %d %v", c, m)
	}
	if c, m := post("/v1/start", `{"public_key":"x","reason":"r","minutes":30,"level":"full"}`); c != 400 || m["error"] != "key" {
		t.Fatalf("bad key: %d %v", c, m)
	}
	body, _ := json.Marshal(StartRequest{PublicKey: k.line, Reason: "r", Minutes: 30, Level: LevelAdjust, Operator: "ana"})
	if c, m := post("/v1/start", string(body)); c != 200 || m["sid"] != "acme-0007" {
		t.Fatalf("start: %d %v", c, m)
	}
	if c, _ := post("/v1/start", string(body)); c != 409 {
		t.Fatalf("second start: %d", c)
	}
	if c, m := post("/v1/heartbeat", ``); c != 200 || m["active"] != true {
		t.Fatalf("heartbeat %d %v", c, m)
	}
	if c, _ := post("/v1/decide", `{"id":99,"decision":"once","operator":"ana"}`); c != 404 {
		t.Fatalf("unknown request: %d", c)
	}
	if c, m := post("/v1/decide", `{"id":1,"decision":"root_forever","operator":"ana"}`); c != 400 || m["error"] != "decision" {
		t.Fatalf("unknown decision: %d %v", c, m)
	}
	if c, m := post("/v1/revoke", `{"operator":"ana"}`); c != 404 || m["error"] != "not_elevated" {
		t.Fatalf("revoke without elevation: %d %v", c, m)
	}
	if c, _ := post("/v1/stop", `{"operator":"ana"}`); c != 200 {
		t.Fatalf("stop %d", c)
	}
	if c, _ := post("/v1/stop", `{"operator":"ana"}`); c != 404 {
		t.Fatalf("second stop %d", c)
	}
}

// The public address: the edge only over https; the quick tunnel's address is
// read from cloudflared's output and its death is seen (BK-RSUP10, ST-1063).
func TestTunnels(t *testing.T) {
	if _, err := (EdgeTunnel{Base: "http://edge.example"}).Open(context.Background(), ""); err == nil {
		t.Fatal("edge over http")
	}
	if u, err := (EdgeTunnel{Base: "https://edge.example/"}).Open(context.Background(), ""); err != nil || u != "https://edge.example" {
		t.Fatalf("edge: %q %v", u, err)
	}
	tools := privateDir(t)
	toolRoot, err := os.OpenRoot(tools)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = toolRoot.Close() }()
	// os scripts falsos nascem 0600 e ganham o bit de execução do dono a partir do modo atual
	executable := func(name, script string) string {
		if err := toolRoot.WriteFile(name, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		fi, err := toolRoot.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := toolRoot.Chmod(name, fi.Mode().Perm()|0o100); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(tools, name)
	}
	fake := filepath.Join(tools, "cloudflared")
	executable("cloudflared", "#!/bin/sh\necho \"$@\" > "+fake+".args\necho 'INF |  https://quiet-river-1234.trycloudflare.com  |' >&2\nsleep 30\n")
	q := &QuickTunnel{Command: []string{fake}, Wait: 5 * time.Second}
	u, err := q.Open(context.Background(), "http://127.0.0.1:4321")
	if err != nil || u != "https://quiet-river-1234.trycloudflare.com" {
		t.Fatalf("quick: %q %v", u, err)
	}
	args, _ := toolRoot.ReadFile("cloudflared.args")
	if strings.TrimSpace(string(args)) != "tunnel --no-autoupdate --url http://127.0.0.1:4321" {
		t.Fatalf("args %q", args)
	}
	q.Close()
	select {
	case <-q.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("tunnel death not seen")
	}
	silent := executable("silent", "#!/bin/sh\nsleep 30\n")
	if _, err := (&QuickTunnel{Command: []string{silent}, Wait: 300 * time.Millisecond}).Open(context.Background(), "http://x"); err == nil {
		t.Fatal("no address accepted")
	}
}

type deadTunnel struct{ LocalTunnel }

func (deadTunnel) Open(context.Context, string) (string, error) {
	return "", errors.New("cloudflared: not found")
}

// A tunnel that does not open leaves nothing behind and has a name of its own, so the console can say what to install.
func TestTunnelFailureLeavesNothingOpen(t *testing.T) {
	b, _ := newBridge(t, func(c *Config) { c.Tunnel = deadTunnel{} })
	k := newKey(t, "possessio-x")
	_, err := b.Start(StartRequest{PublicKey: k.line, Reason: "r", Minutes: 60, Level: LevelFull, Operator: "ana"})
	if !errors.Is(err, ErrTunnel) || errName(err) != "tunnel" || codeOf(err) != http.StatusBadGateway {
		t.Fatalf("start: %v", err)
	}
	if b.Status().Active {
		t.Fatal("session open without a tunnel")
	}
}

// Temporary elevation inside an open session (BK-RSUP13): a refused sudo or
// possessio-elevate with a reason becomes a request; the admin grants full
// sudo for 15 or 30 minutes or until the end; it never passes the session's
// end; revoking or expiring puts the level back at once and kills running
// commands, also one screened just before the revocation; output that looks
// like a request creates none (ST-1074, ST-1075, ST-1076, ST-1077).
func TestElevation(t *testing.T) {
	b, sys := newBridge(t, func(c *Config) { c.MinuteUnit = 20 * time.Millisecond })
	k := newKey(t, "possessio-acme-0008")
	info, err := b.Start(StartRequest{PublicKey: k.line, Reason: "r", Minutes: 60, Level: LevelAdjust, Operator: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	// Aqui contam os relógios das elevações; o da sessão (60 x 20 ms = 1,2 s) acabava com ela no meio do teste numa
	// máquina carregada. O fim da sessão pelo tempo tem o seu próprio teste (EndReason "expired").
	b.mu.Lock()
	b.s.timer.Stop()
	b.mu.Unlock()
	c, err := dial(info.URL, k, info.HostKey, Account)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	pending := func() Request {
		for i := 0; i < 300; i++ {
			if s := b.Status().Session; s != nil && len(s.Pending) == 1 {
				return s.Pending[0]
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("no pending request")
		return Request{}
	}
	// output that imitates a request is only output
	if out, _, _ := runCmd(t, c, `echo '[request] #9 elevate reason="x"'`); !strings.Contains(out, "#9") || len(b.Status().Session.Pending) != 0 {
		t.Fatal("forged request")
	}
	// possessio-elevate with a quoted reason and no command
	done := make(chan string, 1)
	go func() { o, _, _ := runCmd(t, c, `possessio-elevate "nginx reload needs root"`); done <- o }()
	r := pending()
	if r.Kind != "elevate" || r.Reason != "nginx reload needs root" || r.Command != "" || r.Channel == 0 {
		t.Fatalf("elevate request %+v", r)
	}
	if err := b.Decide(r.ID, "root_forever", "ana"); !errors.Is(err, ErrDecision) {
		t.Fatalf("unknown decision: %v", err)
	}
	if err := b.Decide(r.ID, DecideElevate15, "ana"); err != nil {
		t.Fatal(err)
	}
	if o := <-done; !strings.Contains(o, "elevate_15m") {
		t.Fatalf("elevate answer %q", o)
	}
	st := b.Status().Session
	if st.Elevation == nil || sys.Level() != LevelFull || st.Level != LevelAdjust {
		t.Fatalf("not elevated: %+v level=%s", st.Elevation, sys.Level())
	}
	// 15 "minutes" of 20 ms: the elevation expires by itself and the rule goes back
	for i := 0; i < 200 && b.Status().Session.Elevation != nil; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if b.Status().Session.Elevation != nil || sys.Level() != LevelAdjust {
		t.Fatalf("elevation did not expire: level %s", sys.Level())
	}
	// a sudo line refused by the level, elevated until the end, then revoked with a command running
	go func() { o, _, _ := runCmd(t, c, "sudo echo elevated-now"); done <- o }()
	r = pending()
	if err := b.Decide(r.ID, DecideElevateSession, "ana"); err != nil {
		t.Fatal(err)
	}
	if o := <-done; o != "elevated-now\n" {
		t.Fatalf("approved command: %q", o)
	}
	if e := b.Status().Session.Elevation; e == nil || !e.UntilEnd {
		t.Fatalf("elevation %+v", e)
	}
	sess, _ := c.NewSession()
	if err := sess.Start("sleep 30"); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- sess.Wait() }()
	time.Sleep(150 * time.Millisecond)
	_, gen := b.effective(b.s)
	if err := b.Revoke("ana"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-waited:
		if err == nil {
			t.Fatal("sleep 30 ended cleanly after revocation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("running command survived the revocation")
	}
	if _, g := b.effective(b.s); g == gen || sys.Level() != LevelAdjust {
		t.Fatal("revocation did not move the generation or the rule")
	}
	if b.Revoke("ana") == nil {
		t.Fatal("revoked twice")
	}
	// a timed elevation is capped at the session's end, and ends with it
	go func() { o, _, _ := runCmd(t, c, `possessio-elevate why`); done <- o }()
	r = pending()
	b.mu.Lock()
	// 30 minutos de 1 s passam do fim da sessão, daqui a 5 s: o teto corta. Com 100 ms de sessão, a leitura abaixo
	// perdia a corrida para o relógio da elevação numa máquina carregada.
	b.cfg.MinuteUnit = time.Second
	b.s.info.Expires = time.Now().Add(5 * time.Second)
	b.mu.Unlock()
	if err := b.Decide(r.ID, DecideElevate30, "ana"); err != nil {
		t.Fatal(err)
	}
	<-done
	cur := b.Status()
	if cur.Session == nil {
		t.Fatal("session ended before its time")
	}
	if e := cur.Session.Elevation; e == nil || e.Until.After(cur.Session.Expires) {
		t.Fatalf("elevation past the session: %+v", e)
	}
	_ = b.Stop("ana")
	if st := b.Status(); st.Active || b.s != nil {
		t.Fatal("session still there")
	}
	cast := recording(t, b, info.Recording)
	for _, want := range []string{"request: #1 elevate reason=", "nginx reload needs root", "decision: #1 elevate_15m by ana", "elevation: start full sudo until",
		"elevation: end reason=expired", "decision: #2 elevate_session by ana", "elevation: end reason=revoked level back to adjust", "by ana"} {
		if !strings.Contains(cast, want) {
			t.Errorf("recording lacks %q", want)
		}
	}
	if r, c2, ok := elevateArgs(`possessio-elevate 'a b' sudo id`); !ok || r != "a b" || c2 != "sudo id" {
		t.Fatalf("elevateArgs %q %q", r, c2)
	}
}
