// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Settings is ban.env: what fail2ban watches, how it counts and what a ban does (BK-BAN01).
type Settings struct {
	Edge       bool     // jail possessio-edge on the log of requests the WAF refused at the edge
	Nginx      bool     // jail possessio-modsecurity on an nginx error log with ModSecurity refusals
	NginxLog   string   // that log
	Jails      []string // jails that already exist on the server and also get the Cloudflare action
	MaxRetry   int
	FindTime   int // seconds
	BanTime    int // seconds
	Local      bool
	Cloudflare bool
	// AppAPI says the zone serves the API of a mobile app. Then a ban never goes to Cloudflare (ST-710): a carrier
	// CGNAT address carries many customers, an IP Access rule covers every host name of the zone and a native app cannot
	// solve a challenge. The WAF still refuses each attack request (BK-BAN28).
	AppAPI bool
	Zone   string
	Mode   string
	// Scope is where a Cloudflare ban applies (BK-BAN33): hosts (a custom rule limited to CFHosts, the default of a
	// new ban.env) or zone (an IP Access rule on every host name of the zone). ScopeImplicit says ban.env had no
	// POSSESSIO_BAN_CF_SCOPE: a file written before the scope existed keeps the zone, as it did, and the helper says
	// so (ScopeNote) instead of narrowing it in silence.
	Scope         string
	CFHosts       []string
	ScopeImplicit bool
	// Trap turns on the jail of the decoy subdomain (S-0066, BK-TRAP06): one request to the decoy name puts the
	// address under a Cloudflare challenge (TrapMode, never block) for TrapBanTime seconds, with no local ban.
	Trap        bool
	TrapBanTime int
	Ignore      []netip.Prefix // never banned, besides Cloudflare and private ranges
	// How the nginx in front of the application learns the client address (realip snippet).
	NginxClientIP string // direct | cloudflare | proxies
	NginxHeader   string // cf-connecting-ip | x-forwarded-for
	NginxProxies  []netip.Prefix
}

// Defaults are what the console offers first.
func Defaults() Settings {
	return Settings{Edge: true, MaxRetry: 3, FindTime: 600, BanTime: 3600, Local: true, Mode: "block", Scope: ScopeHosts, TrapBanTime: TrapBanDefault,
		NginxClientIP: "direct", NginxHeader: "cf-connecting-ip", NginxLog: "/var/log/nginx/error.log"}
}

// File paths on the protection server.
const (
	EnvPath  = "/etc/possessio/ban.env"
	AuthFile = "/etc/possessio/secrets/cloudflare.token"
	// EdgeJournalMatch picks the edge refusals in the journal: the Envoy container's standard output (PRIORITY 6;
	// its own log goes to stderr, 3) written by the container engine (root) under the tag possessio-edge. A local
	// process cannot forge _UID; a line on stdout of another container has another tag.
	EdgeJournalMatch = "CONTAINER_TAG=possessio-edge _UID=0 PRIORITY=6"
	Command          = "sudo /opt/possessio/current/deploy/container/ban.sh apply ban.env"
	AuthCommand      = "sudo /opt/possessio/current/deploy/container/ban.sh token"
)

var (
	envKeyRe   = regexp.MustCompile(`^POSSESSIO_BAN_(EDGE|NGINX|NGINX_LOG|JAILS|MAXRETRY|FINDTIME|BANTIME|LOCAL|CF|CF_ZONE|CF_MODE|CF_SCOPE|CF_HOSTS|IGNORE|NGINX_CLIENT_IP|NGINX_HEADER|NGINX_PROXIES|APP_API|TRAP|TRAP_BANTIME)$`)
	envValueRe = regexp.MustCompile(`^[A-Za-z0-9._/:,-]*$`)
	logPathRe  = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)
)

// Jails that never get the Cloudflare action: blocking an address at the HTTP proxy does not protect SSH, and
// recidive bans for days on what the other jails already decided (BK-BAN06).
var refusedJails = regexp.MustCompile(`^(sshd.*|ssh.*|recidive|dropbear|selinux-ssh|possessio-edge|possessio-modsecurity|possessio-trap)$`)

const (
	maxList = 32
)

// ErrSettings explains which field is wrong.
type ErrSettings struct{ Field string }

func (e *ErrSettings) Error() string { return "ban: " + e.Field }

func bad(f string) error { return &ErrSettings{f} }

// ParseEnv reads ban.env with the known keys only; nothing is executed (same rule as apps.env).
func ParseEnv(text string) (Settings, error) {
	s := Defaults()
	s.Edge = false
	kv := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || !envKeyRe.MatchString(k) {
			return s, bad("key")
		}
		if !envValueRe.MatchString(v) {
			return s, bad("value " + k)
		}
		if _, dup := kv[k]; dup {
			return s, bad("repeated " + k)
		}
		kv[k] = v
	}
	onoff := func(k string, dst *bool) error {
		switch kv[k] {
		case "on":
			*dst = true
		case "off", "":
			*dst = false
		default:
			return bad(k)
		}
		return nil
	}
	num := func(k string, dst *int) error {
		if v, ok := kv[k]; ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				return bad(k)
			}
			*dst = n
		}
		return nil
	}
	local := "on"
	if v, ok := kv["POSSESSIO_BAN_LOCAL"]; ok {
		local = v
	}
	for _, err := range []error{onoff("POSSESSIO_BAN_EDGE", &s.Edge), onoff("POSSESSIO_BAN_NGINX", &s.Nginx),
		onoff("POSSESSIO_BAN_CF", &s.Cloudflare), onoff("POSSESSIO_BAN_APP_API", &s.AppAPI), onoff("POSSESSIO_BAN_TRAP", &s.Trap),
		num("POSSESSIO_BAN_TRAP_BANTIME", &s.TrapBanTime), num("POSSESSIO_BAN_MAXRETRY", &s.MaxRetry),
		num("POSSESSIO_BAN_FINDTIME", &s.FindTime), num("POSSESSIO_BAN_BANTIME", &s.BanTime)} {
		if err != nil {
			return s, err
		}
	}
	switch local {
	case "on":
		s.Local = true
	case "off":
		s.Local = false
	default:
		return s, bad("POSSESSIO_BAN_LOCAL")
	}
	str := func(k string, dst *string) {
		if v, ok := kv[k]; ok {
			*dst = v
		}
	}
	str("POSSESSIO_BAN_NGINX_LOG", &s.NginxLog)
	str("POSSESSIO_BAN_CF_ZONE", &s.Zone)
	str("POSSESSIO_BAN_CF_MODE", &s.Mode)
	if v, ok := kv["POSSESSIO_BAN_CF_SCOPE"]; ok {
		s.Scope = v
	} else {
		s.Scope, s.ScopeImplicit = ScopeZone, true
	}
	if v := kv["POSSESSIO_BAN_CF_HOSTS"]; v != "" {
		s.CFHosts = strings.Split(v, ",")
	}
	str("POSSESSIO_BAN_NGINX_CLIENT_IP", &s.NginxClientIP)
	str("POSSESSIO_BAN_NGINX_HEADER", &s.NginxHeader)
	if v := kv["POSSESSIO_BAN_JAILS"]; v != "" {
		s.Jails = strings.Split(v, ",")
	}
	var err error
	if s.Ignore, err = ParsePrefixList(kv["POSSESSIO_BAN_IGNORE"], ","); err != nil {
		return s, bad("POSSESSIO_BAN_IGNORE")
	}
	if s.NginxProxies, err = ParsePrefixList(kv["POSSESSIO_BAN_NGINX_PROXIES"], ","); err != nil {
		return s, bad("POSSESSIO_BAN_NGINX_PROXIES")
	}
	return s, s.Validate()
}

// Validate applies the rules of BK-BAN01.
func (s Settings) Validate() error {
	switch {
	case !s.Edge && !s.Nginx && !s.Trap && len(s.Jails) == 0:
		return bad("nothing to watch: edge, nginx, the decoy or an existing jail")
	case s.MaxRetry < 1 || s.MaxRetry > 50:
		return bad("maxretry 1..50")
	case s.FindTime < 60 || s.FindTime > 86400:
		return bad("findtime 60..86400 s")
	case s.BanTime < 60 || s.BanTime > 30*86400:
		return bad("bantime 60 s..30 days")
	case s.AppAPI && s.Cloudflare:
		return bad("the zone serves a mobile app API: no ban at Cloudflare (a carrier address carries many customers)")
	case !s.Local && !s.Cloudflare:
		return bad("a ban must do something: local, cloudflare or both")
	case s.Trap && s.AppAPI:
		return bad("the zone serves a mobile app API: the decoy only feeds the deception zone, never a ban at Cloudflare")
	case s.Trap && !s.Cloudflare:
		return bad("the decoy ban is a Cloudflare challenge: turn cloudflare on (there is no local ban for the decoy)")
	case s.TrapBanTime < 60 || s.TrapBanTime > TrapBanMax:
		return bad("decoy bantime 60 s..1 day")
	case len(s.Jails) > maxList || len(s.Ignore) > maxList || len(s.NginxProxies) > maxList:
		return bad("at most 32 items per list")
	}
	if s.Nginx && (!logPathRe.MatchString(s.NginxLog) || strings.Contains(s.NginxLog, "..")) {
		return bad("nginx log path")
	}
	seen := map[string]bool{}
	for _, j := range s.Jails {
		if !jailRe.MatchString(j) || seen[j] {
			return bad("jail " + j)
		}
		if refusedJails.MatchString(j) {
			return bad("jail " + j + " never gets the Cloudflare action")
		}
		seen[j] = true
	}
	if len(s.Jails) > 0 && !s.Cloudflare {
		return bad("existing jails only make sense with cloudflare on")
	}
	if s.Cloudflare {
		if !zoneRe.MatchString(s.Zone) {
			return bad("cloudflare zone id (32 hex)")
		}
		if !Modes[s.Mode] {
			return bad("cloudflare mode")
		}
		switch s.Scope {
		case ScopeHosts:
			if err := CheckHosts(s.CFHosts); err != nil {
				return bad("cloudflare hosts: " + err.Error())
			}
		case ScopeZone:
			if len(s.CFHosts) > 0 {
				return bad("cloudflare hosts only with scope hosts")
			}
		default:
			return bad("cloudflare scope (zone or hosts)")
		}
	}
	for _, p := range s.Ignore {
		if p.Bits() == 0 {
			return bad("ignore list cannot hold everything")
		}
	}
	switch s.NginxClientIP {
	case "direct":
	case "cloudflare", "proxies":
		if s.NginxHeader != "cf-connecting-ip" && s.NginxHeader != "x-forwarded-for" {
			return bad("nginx header")
		}
		if s.NginxClientIP == "proxies" && len(s.NginxProxies) == 0 {
			return bad("nginx proxies: at least one")
		}
		if s.NginxClientIP == "proxies" && s.NginxHeader == "cf-connecting-ip" {
			return bad("cf-connecting-ip only with cloudflare")
		}
		for _, p := range s.NginxProxies {
			if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
				return bad("nginx proxies: range too wide")
			}
		}
	default:
		return bad("nginx client ip")
	}
	return nil
}

func joinPrefixes(ps []netip.Prefix, sep string) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, sep)
}

func onoff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// RenderEnv writes ban.env in a stable order.
func (s Settings) RenderEnv() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Possessio: bloqueio de atacantes (fail2ban e Cloudflare). Aplique com: %s\n", Command)
	fmt.Fprintf(&b, "# O token da Cloudflare nunca fica aqui: grave com %s\n", AuthCommand)
	w := func(k, v string) { fmt.Fprintf(&b, "POSSESSIO_BAN_%s=%s\n", k, v) }
	w("EDGE", onoff(s.Edge))
	w("NGINX", onoff(s.Nginx))
	if s.Nginx {
		w("NGINX_LOG", s.NginxLog)
	}
	if len(s.Jails) > 0 {
		w("JAILS", strings.Join(s.Jails, ","))
	}
	w("MAXRETRY", strconv.Itoa(s.MaxRetry))
	w("FINDTIME", strconv.Itoa(s.FindTime))
	w("BANTIME", strconv.Itoa(s.BanTime))
	w("LOCAL", onoff(s.Local))
	w("APP_API", onoff(s.AppAPI))
	w("CF", onoff(s.Cloudflare))
	if s.Trap {
		w("TRAP", "on")
		w("TRAP_BANTIME", strconv.Itoa(s.TrapBanTime))
	}
	if s.Cloudflare {
		w("CF_ZONE", s.Zone)
		w("CF_MODE", s.Mode)
		w("CF_SCOPE", s.Scope)
		if s.Scope == ScopeHosts {
			w("CF_HOSTS", strings.Join(s.CFHosts, ","))
		}
	}
	if len(s.Ignore) > 0 {
		w("IGNORE", joinPrefixes(s.Ignore, ","))
	}
	w("NGINX_CLIENT_IP", s.NginxClientIP)
	if s.NginxClientIP != "direct" {
		w("NGINX_HEADER", s.NginxHeader)
	}
	if s.NginxClientIP == "proxies" {
		w("NGINX_PROXIES", joinPrefixes(s.NginxProxies, ","))
	}
	return b.String()
}

// ScopeNote is the line the helper writes about the scope of a Cloudflare ban, empty when Cloudflare is off.
func (s Settings) ScopeNote() string {
	switch {
	case !s.Cloudflare:
		return ""
	case s.ScopeImplicit:
		return "scope=zone: ban.env has no POSSESSIO_BAN_CF_SCOPE, so a ban still covers every host name of the zone as before; " +
			"set POSSESSIO_BAN_CF_SCOPE=hosts and POSSESSIO_BAN_CF_HOSTS to limit it to the protected applications (BK-BAN33)"
	case s.Scope == ScopeZone:
		return "scope=zone: a ban covers every host name of the zone"
	default:
		return "scope=hosts: " + strings.Join(s.CFHosts, ",")
	}
}

// ModeFor is what Cloudflare does to an address banned by this jail: the decoy jail always challenges (TrapMode,
// BK-TRAP07); every other jail uses the mode of ban.env.
func (s Settings) ModeFor(jail string) string {
	if jail == TrapJail {
		return TrapMode
	}
	return s.Mode
}

// Spared is every range that must never be banned under these settings: Cloudflare, the trusted proxies of nginx
// and the ignore list (the private ranges are added by Target).
func (s Settings) Spared() []netip.Prefix {
	out := append([]netip.Prefix{}, s.Ignore...)
	return append(out, s.NginxProxies...)
}
