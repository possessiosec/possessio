// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

func trapSettings() TrapSettings {
	return TrapSettings{Zone: testZone, Host: "admin.example.com", Target: netip.MustParseAddr("203.0.113.10")}
}

// BK-TRAP01, BK-TRAP02: known keys only, a subdomain that does not give the bait away, a public IPv4 target.
func TestParseTrapEnv(t *testing.T) {
	s := trapSettings()
	got, err := ParseTrapEnv(s.RenderTrapEnv())
	if err != nil || got != s {
		t.Fatalf("round trip: %v %+v", err, got)
	}
	bad := map[string]string{
		"unknown key":   "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_HOST=admin.example.com\nPOSSESSIO_TRAP_TARGET=203.0.113.10\nX=1\n",
		"repeated":      "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_ZONE=" + testZone + "\n",
		"shell":         "POSSESSIO_TRAP_ZONE=$(id)\n",
		"apex":          "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_HOST=example.com\nPOSSESSIO_TRAP_TARGET=203.0.113.10\n",
		"wildcard":      "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_HOST=*.example.com\nPOSSESSIO_TRAP_TARGET=203.0.113.10\n",
		"giveaway":      "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_HOST=honeypot.example.com\nPOSSESSIO_TRAP_TARGET=203.0.113.10\n",
		"giveaway pt":   "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_HOST=isca-1.example.com\nPOSSESSIO_TRAP_TARGET=203.0.113.10\n",
		"upper":         "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_HOST=Admin.example.com\nPOSSESSIO_TRAP_TARGET=203.0.113.10\n",
		"private":       "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_HOST=admin.example.com\nPOSSESSIO_TRAP_TARGET=10.0.0.5\n",
		"loopback":      "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_HOST=admin.example.com\nPOSSESSIO_TRAP_TARGET=127.0.0.1\n",
		"ipv6":          "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_HOST=admin.example.com\nPOSSESSIO_TRAP_TARGET=2001:db8::1\n",
		"missing host":  "POSSESSIO_TRAP_ZONE=" + testZone + "\nPOSSESSIO_TRAP_TARGET=203.0.113.10\n",
		"zone too long": "POSSESSIO_TRAP_ZONE=" + testZone + "0\nPOSSESSIO_TRAP_HOST=admin.example.com\nPOSSESSIO_TRAP_TARGET=203.0.113.10\n",
	}
	for name, text := range bad {
		if _, err := ParseTrapEnv(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a decoy word deeper in the name is fine: only the label a scanner sees first matters
	if err := ValidTrapHost("staging.trap-team.example.com"); err != nil {
		t.Errorf("deeper label refused: %v", err)
	}
}

// BK-TRAP03, BK-TRAP04: one proxied A record with the Possessio comment; apply is idempotent and fixes drift.
func TestApplyTrap(t *testing.T) {
	f, srv, c := newFake()
	defer srv.Close()
	ctx := context.Background()
	s := trapSettings()
	p, err := c.ApplyTrap(ctx, s)
	if err != nil || p.Action != "created" {
		t.Fatalf("first apply: %v %+v", err, p)
	}
	if len(f.dns.records) != 1 {
		t.Fatalf("records: %v", f.dns.records)
	}
	r := f.dns.records[0]
	if r["type"] != "A" || r["content"] != "203.0.113.10" || r["proxied"] != true || r["comment"] != TrapComment || r["name"] != "admin.example.com" {
		t.Fatalf("record: %v", r)
	}
	if p, err = c.ApplyTrap(ctx, s); err != nil || p.Action != "unchanged" {
		t.Fatalf("second apply: %v %+v", err, p)
	}
	// somebody turned the proxy off in the dashboard: apply turns it back on, same record
	r["proxied"] = false
	if st, _ := c.TrapStatus(ctx, s); !strings.HasPrefix(st, "wrong: proxy") {
		t.Fatalf("status with proxy off: %q", st)
	}
	if p, err = c.ApplyTrap(ctx, s); err != nil || p.Action != "updated" || p.ID != r["id"] {
		t.Fatalf("drift apply: %v %+v", err, p)
	}
	if st, _ := c.TrapStatus(ctx, s); !strings.HasPrefix(st, "ready") {
		t.Fatalf("status: %q", st)
	}
	for _, q := range f.requests {
		if strings.Contains(q, testToken) {
			t.Fatalf("token in URL: %s", q)
		}
	}
}

// BK-TRAP03: a record somebody else wrote under the name stops the command and stays untouched; off removes only ours.
func TestTrapNeverTouchesOthers(t *testing.T) {
	f, srv, c := newFake()
	defer srv.Close()
	ctx := context.Background()
	s := trapSettings()
	f.addRecord("CNAME", "admin.example.com", "intranet.example.net", false, "")
	if _, err := c.ApplyTrap(ctx, s); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("apply over a foreign record: %v", err)
	}
	if n, err := c.RemoveTrap(ctx, s.Host); err != nil || n != 0 || len(f.dns.records) != 1 {
		t.Fatalf("off removed a foreign record: %d %v %v", n, err, f.dns.records)
	}
	if st, _ := c.TrapStatus(ctx, s); !strings.Contains(st, "not created by Possessio") {
		t.Fatalf("status: %q", st)
	}
	f.dns.records = nil
	if _, err := c.ApplyTrap(ctx, s); err != nil {
		t.Fatal(err)
	}
	f.addRecord("TXT", "other.example.com", "x", false, TrapComment)
	if n, err := c.RemoveTrap(ctx, s.Host); err != nil || n != 1 || len(f.dns.records) != 1 || f.dns.records[0]["name"] != "other.example.com" {
		t.Fatalf("off: %d %v %v", n, err, f.dns.records)
	}
	if st, _ := c.TrapStatus(ctx, s); st != "missing" {
		t.Fatalf("status after off: %q", st)
	}
}

// The decoy must be under the zone of the token; two of our records is a state we did not make.
func TestApplyTrapRefusals(t *testing.T) {
	f, srv, c := newFake()
	defer srv.Close()
	ctx := context.Background()
	s := trapSettings()
	s.Host = "admin.example.org"
	if _, err := c.ApplyTrap(ctx, s); err == nil || !strings.Contains(err.Error(), "not under the zone") {
		t.Fatalf("other zone: %v", err)
	}
	s = trapSettings()
	f.addRecord("A", s.Host, "203.0.113.10", true, TrapComment)
	f.addRecord("A", s.Host, "203.0.113.11", true, TrapComment)
	if _, err := c.ApplyTrap(ctx, s); err == nil {
		t.Fatal("two records of ours accepted")
	}
	s.Zone = strings.Repeat("f", 32)
	if _, err := c.ApplyTrap(ctx, s); err == nil {
		t.Fatal("zone different from the client accepted")
	}
}

// BK-TRAP06, BK-TRAP07: the decoy jail bans on one hit, only at Cloudflare, with a challenge, for a short time.
func TestTrapJail(t *testing.T) {
	s := Defaults()
	s.Cloudflare, s.Zone, s.Trap = true, testZone, true
	s.CFHosts = []string{"app.example.com"} // the default scope is hosts (BK-BAN33)
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	back, err := ParseEnv(s.RenderEnv())
	if err != nil || !back.Trap || back.TrapBanTime != TrapBanDefault {
		t.Fatalf("round trip: %v %+v", err, back)
	}
	var jails, filter string
	for _, f := range s.Files() {
		switch f.Path {
		case "/etc/fail2ban/jail.d/possessio.local":
			jails = f.Content
		case "/etc/fail2ban/filter.d/possessio-trap.conf":
			filter = f.Content
		}
	}
	i := strings.Index(jails, "[possessio-trap]")
	if i < 0 {
		t.Fatalf("no trap jail:\n%s", jails)
	}
	trap := jails[i:]
	for _, want := range []string{"enabled  = true", "maxretry = 1", "bantime  = 900", "action   = possessio-cloudflare[name=possessio-trap]", "backend  = systemd", "journalmatch = " + EdgeJournalMatch} {
		if !strings.Contains(trap, want) {
			t.Errorf("trap jail without %q:\n%s", want, trap)
		}
	}
	if strings.Contains(trap, "iptables") {
		t.Errorf("trap jail has a local ban:\n%s", trap)
	}
	if !strings.Contains(filter, "possessio-edge trap ip=<ADDR>") {
		t.Errorf("filter: %s", filter)
	}
	// O Envoy não escreve arquivo de log (perfil AppArmor da borda): a isca, como as recusas, sai no journal.
	if strings.Contains(trap, "logpath") || strings.Contains(filter, "datepattern") {
		t.Errorf("trap jail reads a file instead of the journal:\n%s\n%s", trap, filter)
	}
	m := regexp.MustCompile(`(?m)^failregex = (.*)$`).FindStringSubmatch(filter)
	if m == nil {
		t.Fatalf("filter without failregex: %s", filter)
	}
	re := regexp.MustCompile(strings.ReplaceAll(m[1], "<ADDR>", `(?P<addr>[0-9a-fA-F.:]+)`))
	journal := "host possessio-edge[812]: 2026-12-17T02:00:00Z possessio-edge trap ip=203.0.113.9 peer=172.64.1.2 code=403 rid=abc"
	if got := re.FindStringSubmatch(journal); got == nil || got[re.SubexpIndex("addr")] != "203.0.113.9" {
		t.Errorf("trap filter does not read the journal line %q (%v)", journal, got)
	}
	if re.MatchString("host possessio-edge[812]: 2026-12-17T02:00:00Z possessio-edge refused ip=203.0.113.9 peer=172.64.1.2 code=403 by=possessio_waf rid=abc") {
		t.Error("trap filter matches an edge refusal")
	}
	if got := s.CloudflareJails(); got[len(got)-1] != TrapJail {
		t.Errorf("cloudflare jails: %v", got)
	}
	if s.ModeFor(TrapJail) != "managed_challenge" || s.ModeFor(EdgeJail) != "block" {
		t.Errorf("modes: %s %s", s.ModeFor(TrapJail), s.ModeFor(EdgeJail))
	}
	for name, mut := range map[string]func(*Settings){
		"no cloudflare": func(x *Settings) { x.Cloudflare = false },
		"app api":       func(x *Settings) { x.AppAPI = true; x.Cloudflare = false; x.Local = true },
		"too long":      func(x *Settings) { x.TrapBanTime = TrapBanMax + 1 },
		"too short":     func(x *Settings) { x.TrapBanTime = 59 },
		"existing jail": func(x *Settings) { x.Jails = []string{TrapJail} },
	} {
		x := s
		mut(&x)
		if x.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	off := Defaults()
	for _, f := range off.Files() {
		if f.Path == "/etc/fail2ban/jail.d/possessio.local" && !strings.Contains(f.Content, "[possessio-trap]\nenabled = false") {
			t.Errorf("trap jail not disabled by default:\n%s", f.Content)
		}
	}
}
