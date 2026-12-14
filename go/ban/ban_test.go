// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

// BK-BAN07, BK-BAN09: ban, unban; ban again is idempotent; unban removes every rule of the jail and only those.
func TestBanUnbanRoundTrip(t *testing.T) {
	f, srv, c := newFake()
	defer srv.Close()
	a := netip.MustParseAddr("192.0.2.10")
	other := f.addRule("192.0.2.10", "block", "manual block by the team", time.Now().Add(-time.Hour))
	f.addRule("192.0.2.10", "block", Note("nginx-botsearch"), time.Now().Add(-time.Hour))
	if err := c.Ban(ctx, a, "block", "possessio-edge"); err != nil {
		t.Fatal(err)
	}
	if err := c.Ban(ctx, a, "block", "possessio-edge"); err != nil {
		t.Fatal(err)
	}
	rules, err := c.Rules(ctx, &a, "possessio-edge")
	if err != nil || len(rules) != 2 {
		t.Fatalf("want the two rules of the jail, got %v %v", rules, err)
	}
	n, err := c.Unban(ctx, a, "possessio-edge")
	if err != nil || n != 2 {
		t.Fatalf("unban removed %d: %v", n, err)
	}
	if len(f.rules) != 2 {
		t.Fatalf("rules of other jails and manual rules must stay: %v", f.rules)
	}
	if f.rules[0]["id"] != other {
		t.Fatal("manual rule touched")
	}
	if n, err := c.Unban(ctx, a, "possessio-edge"); err != nil || n != 0 {
		t.Fatalf("second unban: %d %v", n, err)
	}
}

// A duplicate refused by the API counts as banned when the rule of the jail is there with the same mode.
func TestBanDuplicateIsBanned(t *testing.T) {
	f, srv, c := newFake()
	defer srv.Close()
	f.dupError = true
	a := netip.MustParseAddr("2001:db8::7")
	if err := c.Ban(ctx, a, "block", "j1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Ban(ctx, a, "block", "j1"); err != nil {
		t.Fatalf("duplicate of our own rule must count as banned: %v", err)
	}
	if err := c.Ban(ctx, a, "managed_challenge", "j1"); err == nil {
		t.Fatal("a duplicate in another mode is not our ban")
	}
	if f.rules[0]["configuration"].(map[string]any)["target"] != "ip6" {
		t.Fatal("IPv6 must use target ip6")
	}
}

// BK-BAN08: 429 and 5xx are retried; 401 is not, and the error carries no token.
func TestRetryAndErrorsWithoutToken(t *testing.T) {
	f, srv, c := newFake()
	defer srv.Close()
	f.fail = []int{503, 429}
	if err := c.Ban(ctx, netip.MustParseAddr("198.51.100.1"), "block", "j1"); err != nil {
		t.Fatalf("two transient failures must be retried: %v", err)
	}
	f.fail = []int{503, 503, 503}
	if err := c.Ban(ctx, netip.MustParseAddr("198.51.100.2"), "block", "j1"); err == nil {
		t.Fatal("three failures must fail")
	}
	c2, _ := NewClient(testZone, "tok_WRONG_value_1234567890abcdef")
	c2.API, c2.Sleep = srv.URL, func(time.Duration) {}
	err := c2.Ban(ctx, netip.MustParseAddr("198.51.100.3"), "block", "j1")
	if err == nil || strings.Contains(err.Error(), "tok_") {
		t.Fatalf("401 must fail without the token in the message: %v", err)
	}
	for _, r := range f.requests {
		if strings.Contains(r, "tok_") {
			t.Fatalf("token in a URL: %s", r)
		}
	}
}

// BK-BAN09, BK-BAN11: listing reads every page and keeps only exact notes (the API filter is "contains").
func TestRulesPagingAndExactNote(t *testing.T) {
	f, srv, c := newFake()
	defer srv.Close()
	f.pageSize = 3
	for i := 0; i < 7; i++ {
		f.addRule("203.0.113."+string(rune('1'+i)), "block", Note("j1"), time.Now())
	}
	f.addRule("203.0.113.50", "block", Note("j10"), time.Now())
	f.addRule("203.0.113.51", "block", "x "+Note("j1"), time.Now())
	rules, err := c.Rules(ctx, nil, "j1")
	if err != nil || len(rules) != 7 {
		t.Fatalf("want 7 rules of j1 over 3 pages, got %d %v", len(rules), err)
	}
	all, err := c.Rules(ctx, nil, "")
	if err != nil || len(all) != 8 {
		t.Fatalf("want 8 rules of the integration, got %d %v", len(all), err)
	}
}

// BK-BAN10: sync removes orphans older than MinAge, keeps young ones, adds banned addresses without a rule.
func TestSync(t *testing.T) {
	f, srv, c := newFake()
	defer srv.Close()
	now := time.Now()
	f.addRule("203.0.113.1", "block", Note("j1"), now.Add(-time.Hour))   // still banned: kept
	f.addRule("203.0.113.2", "block", Note("j1"), now.Add(-time.Hour))   // orphan: removed
	f.addRule("203.0.113.3", "block", Note("j1"), now.Add(-time.Minute)) // orphan but young: kept
	f.addRule("203.0.113.4", "block", Note("j2"), now.Add(-time.Hour))   // other jail: untouched
	rep, err := c.Sync(ctx, "j1", "block", []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.9")}, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep != (SyncReport{Kept: 1, Removed: 1, Added: 1, Young: 1}) {
		t.Fatalf("report %+v", rep)
	}
	if len(f.rules) != 4 {
		t.Fatalf("rules after sync: %v", f.rules)
	}
}

// BK-BAN03: verify checks the token is active and can read the zone rules before apply.
func TestVerify(t *testing.T) {
	_, srv, c := newFake()
	defer srv.Close()
	if err := c.Verify(ctx); err != nil {
		t.Fatal(err)
	}
}

// BK-BAN04: what is never banned.
func TestTarget(t *testing.T) {
	spared := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	for _, s := range []string{"10.1.2.3", "127.0.0.1", "192.168.0.1", "172.16.5.5", "100.64.1.1", "169.254.1.1", "::1",
		"fe80::1", "fd00::1", "0.0.0.0", "224.0.0.1", "162.158.1.1", "2606:4700::1", "198.51.100.7", "::ffff:10.0.0.1"} {
		if _, err := Target(s, spared); err != ErrSpared {
			t.Errorf("%s must be spared, got %v", s, err)
		}
	}
	for _, s := range []string{"", "x", "1.2.3.4/32", "fe80::1%eth0", "1.2.3.4 ", "1.2.3"} {
		if _, err := Target(s, spared); err == nil || err == ErrSpared {
			t.Errorf("%q must be refused as not an address, got %v", s, err)
		}
	}
	a, err := Target("::ffff:203.0.113.5", spared)
	if err != nil || a.String() != "203.0.113.5" {
		t.Fatalf("mapped address must read as IPv4: %v %v", a, err)
	}
}

// BK-BAN05: the list the Go code trusts is the list the server scripts use.
func TestCloudflareListParity(t *testing.T) {
	a, err := os.ReadFile("cloudflare-ips.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "container", "lib", "cloudflare-ips.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatal("go/ban/cloudflare-ips.txt and deploy/container/lib/cloudflare-ips.txt differ")
	}
	if n := len(CloudflareRanges()); n < 10 {
		t.Fatalf("only %d ranges", n)
	}
}

// openToGroup adds group read to a test file, the mistake LoadToken must refuse.
func openToGroup(t *testing.T, p string) {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, fi.Mode().Perm()|0o040); err != nil {
		t.Fatal(err)
	}
}

// BK-BAN02: the token file must be private and well formed.
func TestLoadToken(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "t")
	_ = os.WriteFile(p, []byte(testToken+"\n"), 0o600)
	if tok, err := LoadToken(p); err != nil || tok != testToken {
		t.Fatalf("good file: %v", err)
	}
	openToGroup(t, p)
	if _, err := LoadToken(p); err == nil || strings.Contains(err.Error(), "tok_") {
		t.Fatalf("a group-readable file must be refused without echoing the token: %v", err)
	}
	_ = os.Chmod(p, 0o600)
	l := filepath.Join(d, "link")
	_ = os.Symlink(p, l)
	if _, err := LoadToken(l); err == nil {
		t.Fatal("a link must be refused")
	}
	_ = os.WriteFile(p, []byte("has space in it but long enough"), 0o600)
	if _, err := LoadToken(p); err == nil || strings.Contains(err.Error(), "space") {
		t.Fatalf("bad format must be refused without echoing it: %v", err)
	}
}

const goodEnv = `POSSESSIO_BAN_EDGE=on
POSSESSIO_BAN_NGINX=on
POSSESSIO_BAN_NGINX_LOG=/var/log/nginx/error.log
POSSESSIO_BAN_JAILS=nginx-botsearch,nginx-limit-req
POSSESSIO_BAN_CF=on
POSSESSIO_BAN_CF_ZONE=0123456789abcdef0123456789abcdef
POSSESSIO_BAN_IGNORE=203.0.113.0/24
POSSESSIO_BAN_NGINX_CLIENT_IP=cloudflare
POSSESSIO_BAN_NGINX_HEADER=cf-connecting-ip
`

// BK-BAN01: ban.env round trip and refusals.
func TestEnv(t *testing.T) {
	s, err := ParseEnv(goodEnv)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := ParseEnv(s.RenderEnv())
	if err != nil || s2.RenderEnv() != s.RenderEnv() {
		t.Fatalf("round trip: %v\n%s\n%s", err, s.RenderEnv(), s2.RenderEnv())
	}
	if strings.Contains(s.RenderEnv(), "TOKEN=") {
		t.Fatal("ban.env never carries the token")
	}
	bad := map[string]string{
		"unknown key":          "POSSESSIO_BAN_TOKEN=abc\n",
		"shell in value":       "POSSESSIO_BAN_NGINX_LOG=/var/log/$(id)\n",
		"repeated key":         "POSSESSIO_BAN_EDGE=on\n",
		"sshd jail":            "POSSESSIO_BAN_JAILS=sshd\n",
		"recidive jail":        "POSSESSIO_BAN_JAILS=nginx-x,recidive\n",
		"bad zone":             "POSSESSIO_BAN_CF_ZONE=xyz\n",
		"bad mode":             "POSSESSIO_BAN_CF_MODE=whitelist\n",
		"wide ignore":          "POSSESSIO_BAN_IGNORE=0.0.0.0/0\n",
		"not canonical":        "POSSESSIO_BAN_IGNORE=203.0.113.5/24\n",
		"dotdot log":           "POSSESSIO_BAN_NGINX_LOG=/var/log/../../etc/shadow\n",
		"maxretry":             "POSSESSIO_BAN_MAXRETRY=0\n",
		"bantime":              "POSSESSIO_BAN_BANTIME=10\n",
		"proxies without list": "POSSESSIO_BAN_NGINX_CLIENT_IP=proxies\n",
	}
	for name, line := range bad {
		k := strings.SplitN(line, "=", 2)[0]
		var kept []string
		for _, l := range strings.Split(goodEnv, "\n") {
			if name == "repeated key" || !strings.HasPrefix(l, k+"=") {
				kept = append(kept, l)
			}
		}
		text := strings.Join(kept, "\n") + line
		if name == "proxies without list" {
			text = strings.ReplaceAll(text, "POSSESSIO_BAN_NGINX_HEADER=cf-connecting-ip\n", "")
		}
		if _, err := ParseEnv(text); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	if _, err := ParseEnv("POSSESSIO_BAN_EDGE=off\nPOSSESSIO_BAN_CF=off\n"); err == nil {
		t.Error("nothing to watch must be refused")
	}
	if _, err := ParseEnv("POSSESSIO_BAN_EDGE=on\nPOSSESSIO_BAN_LOCAL=off\nPOSSESSIO_BAN_CF=off\n"); err == nil {
		t.Error("a ban that does nothing must be refused")
	}
	if _, err := ParseEnv("POSSESSIO_BAN_JAILS=nginx-x\nPOSSESSIO_BAN_CF=off\n"); err == nil {
		t.Error("existing jails without cloudflare must be refused")
	}
}

// BK-BAN06, BK-BAN12, BK-BAN13: what the rendered files say.
func TestFiles(t *testing.T) {
	s, err := ParseEnv(goodEnv)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range s.Files() {
		files[f.Path] = f.Content
		if strings.Contains(f.Content, "tok_") || strings.Contains(strings.ToLower(f.Content), "cftoken") {
			t.Errorf("%s mentions a token", f.Path)
		}
	}
	jail := files["/etc/fail2ban/jail.d/possessio.local"]
	for _, want := range []string{"[possessio-edge]", "backend  = systemd", "journalmatch = " + EdgeJournalMatch, `chain="DOCKER-USER"`, "possessio-cloudflare[name=possessio-edge]",
		"[possessio-modsecurity]", "logpath  = /var/log/nginx/error.log", "possessio-cloudflare[name=possessio-modsecurity]", "162.158.0.0/15", "203.0.113.0/24", "127.0.0.0/8"} {
		if !strings.Contains(jail, want) {
			t.Errorf("jail file lacks %q", want)
		}
	}
	edge := jail[strings.Index(jail, "[possessio-edge]"):strings.Index(jail, "[possessio-modsecurity]")]
	if strings.Contains(edge, "logpath") || strings.Contains(jail, "refused.log") {
		t.Errorf("the edge jail reads the journal, never a file:\n%s", edge)
	}
	zzz := files["/etc/fail2ban/jail.d/zzz-possessio-cloudflare.local"]
	if !strings.Contains(zzz, "[nginx-botsearch]\naction = %(known/action)s\n         possessio-cloudflare[name=nginx-botsearch]") {
		t.Errorf("existing jails must keep their action and add ours:\n%s", zzz)
	}
	act := files["/etc/fail2ban/action.d/possessio-cloudflare.conf"]
	if !strings.Contains(act, "actionban = <helper> ban --jail <name> <ip>") || !strings.Contains(act, "actionunban = <helper> unban --jail <name> <ip>") {
		t.Errorf("action:\n%s", act)
	}
	nx := files["/etc/possessio/nginx/realip.conf"]
	if !strings.Contains(nx, "set_real_ip_from 173.245.48.0/20;") || !strings.Contains(nx, "real_ip_header CF-Connecting-IP;") {
		t.Errorf("realip:\n%s", nx)
	}
	s.NginxClientIP, s.NginxHeader, s.NginxProxies = "proxies", "x-forwarded-for", []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	nx = s.NginxRealIP()
	if strings.Contains(nx, "173.245.48.0/20") || !strings.Contains(nx, "set_real_ip_from 10.20.0.0/16;") || !strings.Contains(nx, "real_ip_recursive on;") {
		t.Errorf("proxies realip:\n%s", nx)
	}
	s.Cloudflare, s.Jails = false, nil
	if strings.Contains(s.jails(), ActionName) {
		t.Error("cloudflare off must not reference the action")
	}
	s.Edge = false
	if !strings.Contains(s.jails(), "[possessio-edge]\nenabled = false") {
		t.Error("edge off must disable the jail explicitly")
	}
}

// ST-710, BK-BAN28: a zone that serves a mobile app API never bans at Cloudflare; a local ban stays possible.
func TestAppAPINeverAtCloudflare(t *testing.T) {
	if _, err := ParseEnv("POSSESSIO_BAN_EDGE=on\nPOSSESSIO_BAN_APP_API=on\nPOSSESSIO_BAN_CF=on\nPOSSESSIO_BAN_CF_ZONE=0123456789abcdef0123456789abcdef\nPOSSESSIO_BAN_CF_MODE=block\n"); err == nil {
		t.Fatal("app API with the Cloudflare action must be refused")
	}
	s, err := ParseEnv("POSSESSIO_BAN_EDGE=on\nPOSSESSIO_BAN_APP_API=on\nPOSSESSIO_BAN_CF=off\n")
	if err != nil || !s.AppAPI || !s.Local || s.Cloudflare {
		t.Fatalf("app API with a local ban: %+v %v", s, err)
	}
	if !strings.Contains(s.RenderEnv(), "POSSESSIO_BAN_APP_API=on\n") {
		t.Fatal("render keeps the app API flag")
	}
	if s2, err := ParseEnv(s.RenderEnv()); err != nil || !s2.AppAPI {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := ParseEnv("POSSESSIO_BAN_EDGE=on\nPOSSESSIO_BAN_APP_API=yes\n"); err == nil {
		t.Fatal("app API takes only on or off")
	}
}
