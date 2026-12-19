// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type grantRig struct {
	b    *Bridge
	in   Install
	priv ed25519.PrivateKey
}

func newGrantRig(t *testing.T, mut func(*Config)) *grantRig {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	in := NewInstall("https://console.example", pub, time.Now())
	dir := t.TempDir()
	r := &grantRig{in: in, priv: priv}
	b, _ := newBridge(t, func(c *Config) {
		c.StateDir = dir
		c.Install = &r.in
		c.Machine = "m1"
		c.MinuteUnit = 20 * time.Millisecond
		if mut != nil {
			mut(c)
		}
	})
	r.b = b
	return r
}

func (r *grantRig) req(k testKey, sid, ticket string, mut func(*Grant)) StartRequest {
	now := time.Now()
	g := Grant{IID: r.in.IID, Ticket: ticket, SID: sid, ClientFingerprint: mustFP(k), Level: LevelRead, Minutes: 60, CodeMinutes: 15,
		Operator: "ana", Nonce: NewNonce(), IssuedAt: now, NotAfter: now.Add(GrantTTL)}
	if mut != nil {
		mut(&g)
	}
	return StartRequest{SID: sid, PublicKey: k.line, Reason: "checkout", Minutes: 60, Level: LevelRead, Operator: "ana",
		Ticket: ticket, CodeMinutes: 15, Grant: SignGrant(r.priv, g)}
}

func mustFP(k testKey) string { return Fingerprint(k.signer.PublicKey()) }

// Access codes (BK-RSUP15): a session opens only for a grant signed by the
// console for this installation, this ticket, this key and these terms; a
// grant works once and only within its minute; a forged, altered or reused
// code is refused (ST-1085, ST-1086).
func TestGrantRequired(t *testing.T) {
	r := newGrantRig(t, nil)
	k := newKey(t, "possessio-acme-0101")
	sid := "acme-0101"

	noGrant := r.req(k, sid, "CH-1", nil)
	noGrant.Grant = ""
	if _, err := r.b.Start(noGrant); !errors.Is(err, ErrGrant) {
		t.Fatalf("no grant: %v", err)
	}
	noTicket := r.req(k, sid, "CH-1", nil)
	noTicket.Ticket = ""
	if _, err := r.b.Start(noTicket); !errors.Is(err, ErrTicket) {
		t.Fatalf("no ticket: %v", err)
	}
	_, other, _ := ed25519.GenerateKey(nil)
	forged := r.req(k, sid, "CH-1", nil)
	g, _ := VerifyGrant(r.priv.Public().(ed25519.PublicKey), forged.Grant)
	forged.Grant = SignGrant(other, g)
	if _, err := r.b.Start(forged); !errors.Is(err, ErrGrant) {
		t.Fatalf("forged: %v", err)
	}
	for name, mut := range map[string]func(*Grant){
		"other installation": func(g *Grant) { g.IID = "i-0000000000000000" },
		"other ticket":       func(g *Grant) { g.Ticket = "CH-2" },
		"other key":          func(g *Grant) { g.ClientFingerprint = "SHA256:x" },
		"higher level":       func(g *Grant) { g.Level = LevelFull },
		"longer":             func(g *Grant) { g.Minutes = 480 },
		"expired grant":      func(g *Grant) { g.IssuedAt, g.NotAfter = time.Now().Add(-2*time.Minute), time.Now().Add(-time.Minute) },
		"too long a grant":   func(g *Grant) { g.NotAfter = g.IssuedAt.Add(time.Hour) },
		"short nonce":        func(g *Grant) { g.Nonce = "x" },
		"other operator":     func(g *Grant) { g.Operator = "mallory" },
		"other session":      func(g *Grant) { g.SID = "s-other" },
		"longer code window": func(g *Grant) { g.CodeMinutes = 60 },
		"issued in the future": func(g *Grant) {
			g.IssuedAt, g.NotAfter = time.Now().Add(2*time.Minute), time.Now().Add(2*time.Minute+30*time.Second)
		},
	} {
		if _, err := r.b.Start(r.req(k, sid, "CH-1", mut)); !errors.Is(err, ErrGrant) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	good := r.req(k, sid, "CH-1", nil)
	info, err := r.b.Start(good)
	if err != nil {
		t.Fatal(err)
	}
	if info.Ticket != "CH-1" || info.Connected || info.ConnectBy.IsZero() {
		t.Fatalf("info: %+v", info)
	}
	_ = r.b.Stop("ana")
	r.b.waitEnded()
	if _, err := r.b.Start(good); !errors.Is(err, ErrGrant) { // the same code again
		t.Fatalf("reused: %v", err)
	}
	// A restart of the bridge does not forget a used code within its minute.
	b2, err := New(r.b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b2.Start(good); !errors.Is(err, ErrGrant) {
		t.Fatalf("reused after restart: %v", err)
	}
	if h := r.b.History(1); len(h) != 1 || h[0].Ticket != "CH-1" {
		t.Fatalf("history: %+v", h)
	}
}

// The access code has a short window: if support does not sign in by then
// the session ends as code_expired; a new code from the console opens a new
// session with no new download; signing in stops the window (BK-RSUP15).
func TestCodeWindow(t *testing.T) {
	r := newGrantRig(t, nil)
	k := newKey(t, "possessio-acme-0102")
	req := r.req(k, "acme-0102", "CH-7", func(g *Grant) { g.CodeMinutes = 5 })
	req.CodeMinutes = 5 // 5 "minutes" = 100 ms
	if _, err := r.b.Start(req); err != nil {
		t.Fatal(err)
	}
	r.b.waitEnded()
	if h := r.b.History(1); h[0].EndReason != "code_expired" {
		t.Fatalf("end: %+v", h[0])
	}
	req = r.req(k, "acme-0102", "CH-7", func(g *Grant) { g.CodeMinutes = 5 })
	req.CodeMinutes = 5
	info, err := r.b.Start(req)
	if err != nil {
		t.Fatal(err)
	}
	c, err := dial(info.URL, k, info.HostKey, Account)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	time.Sleep(250 * time.Millisecond) // past the window
	if out, _, code := runCmd(t, c, "echo still-here"); code != 0 || !strings.Contains(out, "still-here") {
		t.Fatalf("session ended with the code window after sign-in: %q %d", out, code)
	}
	if st := r.b.Status(); !st.Active || !st.Session.Connected {
		t.Fatalf("status: %+v", st.Session)
	}
}

// Revoking the installation (BK-RSUP16, ST-1084, ST-1088): the open session
// ends now, no code opens a new one, and the revocation survives a restart;
// a new installation (new package) is not affected by the old marker.
func TestRevokeInstall(t *testing.T) {
	r := newGrantRig(t, nil)
	k := newKey(t, "possessio-acme-0103")
	if _, err := r.b.Start(r.req(k, "acme-0103", "CH-9", nil)); err != nil {
		t.Fatal(err)
	}
	if err := r.b.RevokeInstall("ana"); err != nil {
		t.Fatal(err)
	}
	r.b.waitEnded()
	if h := r.b.History(1); h[0].EndReason != "install_revoked" {
		t.Fatalf("end: %+v", h[0])
	}
	if _, err := r.b.Start(r.req(k, "acme-0103", "CH-9", nil)); !errors.Is(err, ErrRevoked) {
		t.Fatalf("after revoke: %v", err)
	}
	st := r.b.Status()
	if st.Install == nil || !st.Install.Revoked || st.Install.RevokedBy != "ana" || st.Install.TokenHash != TokenHash(r.in.Token) || st.Install.Machine != "m1" {
		t.Fatalf("install status: %+v", st.Install)
	}
	b2, err := New(r.b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b2.Start(r.req(k, "acme-0103", "CH-9", nil)); !errors.Is(err, ErrRevoked) {
		t.Fatalf("after restart: %v", err)
	}
	fresh := NewInstall("https://console.example", r.priv.Public().(ed25519.PublicKey), time.Now())
	cfg := r.b.cfg
	cfg.Install = &fresh
	b3, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.in = fresh
	if _, err := b3.Start(r.req(k, "acme-0103", "CH-9", nil)); err != nil {
		t.Fatalf("new installation: %v", err)
	}
	_ = b3.Stop("ana")
	b3.waitEnded()
}

// install.json must be private and well formed.
func TestLoadInstall(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	in := NewInstall("https://c", pub, time.Now())
	data, _ := json.Marshal(in)
	p := filepath.Join(t.TempDir(), "install.json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || os.Chmod(p, fi.Mode().Perm()|0o044) != nil { // others can read it now
		t.Fatal(err)
	}
	if _, err := LoadInstall(p); err == nil {
		t.Fatal("0644 install.json accepted")
	}
	_ = os.Chmod(p, 0o600)
	got, err := LoadInstall(p)
	if err != nil || got.IID != in.IID {
		t.Fatalf("load: %v %+v", err, got)
	}
	bad := in
	bad.Issuer = "AAAA"
	data, _ = json.Marshal(bad)
	_ = os.WriteFile(p, data, 0o600)
	if _, err := LoadInstall(p); err == nil {
		t.Fatal("bad issuer accepted")
	}
}
