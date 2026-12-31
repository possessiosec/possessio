// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/applimit"
	"possessiosec.com/possessio/go/ban"
	"possessiosec.com/possessio/go/bodylimit"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Protected applications (BK-CO28): the installer's apps.env (-apps-file,
// read-only) says what the edge protects. The console lists it, lets an
// operator add, edit and remove applications, checks the result with the same
// rules as deploy/container/apps.sh and hands back the new file and the
// command an admin runs on the protection server. The console never writes
// the file nor the gate or edge configuration: a console that is taken over
// must not redirect traffic.

// App is one protected application.
type App struct {
	Name     string `json:"name"`
	Host     string `json:"host"`     // public address the clients use
	Scheme   string `json:"scheme"`   // http or https towards the internal server
	Internal string `json:"internal"` // internal host name or address
	Port     int    `json:"port"`
	Prefix   string `json:"prefix"` // path the gate protects for it
	Mode     string `json:"mode"`   // baseline in the file: enforce, monitor or off
	Owner    string `json:"owner,omitempty"`
	SetAt    string `json:"set_at,omitempty"`
	Expires  string `json:"expires,omitempty"`
	// Platform marks the application for the WAF's platform rules (BK-WAF47, BK-WAF51): "", iis-aspnet or php.
	Platform string `json:"platform,omitempty"`
	// BackendHost is the fixed Host the application receives (BK-WAF50); empty means the public address. The
	// screen never sets it: an admin writes it in apps.env and the console keeps it.
	BackendHost string `json:"backend_host,omitempty"`
	// Relay is the second hop in front of the application (relay.md, BK-RY30): "", observe, block or off; empty
	// means observe, as in apps.sh. The screen never sets it: the installer or an admin writes it and the console
	// keeps it, so an edit made on the screen never turns a relay off or out of block.
	Relay string `json:"relay,omitempty"`
	// BodyLimit is the largest request body of the application, in bytes, inclusive (BK-UL01): 0 means the default
	// (bodylimit.Default, 64 KiB), else bodylimit.Min..bodylimit.Max. apps.sh writes the same number to the edge, the
	// relay, the WAF and the gate.
	BodyLimit int `json:"body_limit,omitempty"`
	// WebSocket lets the application's clients open a WebSocket on one route of its own (BK-WS01..WS04); off by default.
	WebSocket bool `json:"websocket,omitempty"`
	// IdleTimeout is the idle and response timeout of the application's route, in seconds (BK-WS05): 0 means the
	// default (idleDefault, 15 s), else idleMin..idleMax.
	IdleTimeout int `json:"idle_timeout,omitempty"`
	// ExtraMethods are the methods the application uses beyond GET, HEAD, POST and OPTIONS (BK-WAF72): PUT, PATCH and
	// DELETE, separated by commas. The screen never sets it: an admin writes it in apps.env and the console keeps it.
	ExtraMethods string `json:"extra_methods,omitempty"`
}

// Idle timeout of an application's route (BK-WS05): the edge's default and the range apps.sh accepts. 60 s is the
// relay's own cut (ReadTimeout and ResponseHeaderTimeout).
const (
	idleDefault = 15
	idleMin     = 5
	idleMax     = 60
)

var appIdleRe = regexp.MustCompile(`^[1-9][0-9]?$`)

// extraMethodsOK: the same lists apps.sh accepts, each method at most once.
func extraMethodsOK(v string) bool {
	if v == "" {
		return true
	}
	seen := map[string]bool{}
	for _, m := range strings.Split(v, ",") {
		if seen[m] || m != "PUT" && m != "PATCH" && m != "DELETE" {
			return false
		}
		seen[m] = true
	}
	return true
}

func idleOK(n int) bool { return n == 0 || n >= idleMin && n <= idleMax }

func idleOrDefault(n int) int {
	if n == 0 {
		return idleDefault
	}
	return n
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// AppsCommand is what the admin runs on the protection server.
const AppsCommand = "sudo /opt/possessio/current/deploy/container/apps.sh apply apps.env"

// maxApps is the product ceiling (go/applimit, BK-CD92); a license may allow fewer, never more.
const maxApps = applimit.Max

// appsFileMax caps what the console reads of apps.env: 128 applications with every optional key and long names fit
// in about 160 KiB.
const appsFileMax = 256 << 10

var (
	appKeyRe   = regexp.MustCompile(`^POSSESSIO_(APPS|EDGE_(CLIENT_IP|PROXY_CIDRS|PROXY_HOPS|PROVIDER|ORIGIN_PROOF|TRAP_HOST|TRAP_MODE|SECRET_FILES)|CHALLENGE_(PROVIDER|WHEN|SITE_KEY|HOSTNAME|ACTION)|APP_([1-9][0-9]{0,2})_(NAME|HOST|BACKEND_HOST|UPSTREAM|PREFIX|MODE|OWNER|SET_AT|EXPIRES|PLATFORM|RELAY|BODY_LIMIT|WEBSOCKET|IDLE_TIMEOUT|EXTRA_METHODS))$`)
	appValueRe = regexp.MustCompile(`^[A-Za-z0-9.:/@_+,-]*$`)
	appNameRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	appHostRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}$`)
	// Host the application receives: an exact name, never a wildcard, with an optional port from 1 to 65535.
	appBackendHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}(:([1-9][0-9]{0,4}))?$`)
	appInnerRe       = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	appUpRe          = regexp.MustCompile(`^(https?)://([A-Za-z0-9.-]+)(:([0-9]{1,5}))?$`)
	appPrefixRe      = regexp.MustCompile(`^/([A-Za-z0-9._-]+/?)*$`)
	appOwnerRe       = regexp.MustCompile(`^[^ @]+@[^ @]+$`)
)

// appKeyOK: a known key of apps.sh, and the n of POSSESSIO_APP_n_* within 1..maxApps (apps.sh refuses the same key).
func appKeyOK(k string) bool {
	m := appKeyRe.FindStringSubmatch(k)
	if m == nil {
		return false
	}
	if m[4] == "" {
		return true
	}
	_, ok := applimit.Index(m[4])
	return ok
}

type appsError struct{ app, field string }

func (e *appsError) Error() string { return "apps: " + e.app + " " + e.field }

func bad(app, field string) error { return &appsError{app, field} }

// parseApps reads apps.env with the key list of apps.sh; nothing is executed.
func parseApps(text string) ([]App, error) {
	kv := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || !appKeyOK(k) {
			return nil, bad("file", "key")
		}
		if !appValueRe.MatchString(v) {
			return nil, bad("file", "value")
		}
		kv[k] = v
	}
	n, ok := applimit.Index(kv["POSSESSIO_APPS"]) // 1..maxApps, no leading zero: the form apps.sh accepts
	if !ok {
		return nil, bad("file", "count")
	}
	apps := make([]App, 0, n)
	for i := 1; i <= n; i++ {
		g := func(f string) string { return kv[fmt.Sprintf("POSSESSIO_APP_%d_%s", i, f)] }
		a := App{Name: g("NAME"), Host: g("HOST"), Prefix: g("PREFIX"), Mode: g("MODE"), Owner: g("OWNER"), SetAt: g("SET_AT"), Expires: g("EXPIRES"),
			Platform: g("PLATFORM"), BackendHost: g("BACKEND_HOST"), Relay: g("RELAY")}
		if a.Mode == "" {
			a.Mode = "monitor"
		}
		if v := g("BODY_LIMIT"); v != "" {
			n, err := bodylimit.Parse(v)
			if err != nil {
				return nil, bad(a.Name, "body_limit")
			}
			a.BodyLimit = n
		}
		switch g("WEBSOCKET") {
		case "", "off":
		case "on":
			a.WebSocket = true
		default:
			return nil, bad(a.Name, "websocket")
		}
		if a.ExtraMethods = g("EXTRA_METHODS"); !extraMethodsOK(a.ExtraMethods) {
			return nil, bad(a.Name, "extra_methods")
		}
		if v := g("IDLE_TIMEOUT"); v != "" {
			n, err := strconv.Atoi(v)
			if !appIdleRe.MatchString(v) || err != nil || n < idleMin || n > idleMax {
				return nil, bad(a.Name, "idle_timeout")
			}
			if n != idleDefault {
				a.IdleTimeout = n
			}
		}
		m := appUpRe.FindStringSubmatch(g("UPSTREAM"))
		if m == nil {
			return nil, bad(a.Name, "upstream")
		}
		a.Scheme, a.Internal = m[1], m[2]
		a.Port = 80
		if a.Scheme == "https" {
			a.Port = 443
		}
		if m[4] != "" {
			a.Port, _ = strconv.Atoi(m[4]) // 1 a 5 dígitos, conferido em validateApps
		}
		apps = append(apps, a)
	}
	if _, err := edgeFromKV(kv); err != nil {
		return nil, err
	}
	if _, err := challengeFromKV(kv); err != nil {
		return nil, err
	}
	return apps, validateApps(apps)
}

// EdgeClient is how the edge learns the client address (S-0052, BK-BAN14), POSSESSIO_EDGE_* in apps.env, with the
// rules of deploy/container/apps.sh: direct (default), cloudflare (its IPv4 ranges, one hop) or proxies (1 to 32
// IPv4 ranges of /8 or narrower, 1 to 3 hops). With cloudflare, Proof says whether the edge checks the certificate
// only our Cloudflare zone presents (BK-BAN19): off (default), log or require.
type EdgeClient struct {
	Mode  string   `json:"mode"`
	CIDRs []string `json:"cidrs,omitempty"`
	Hops  int      `json:"hops,omitempty"`
	Proof string   `json:"origin_proof,omitempty"`
	// Provider is who is behind the proxies (BK-PM39): "" or cloudflare. An admin writes it in apps.env; the screens
	// keep it while the edge stays behind proxies.
	Provider string `json:"provider,omitempty"`
	// Decoy subdomain (S-0066, BK-TRAP05): the name the edge sends straight to the deception zone, and how (jail or
	// static). Kept by every screen that writes apps.env again.
	TrapHost string `json:"trap_host,omitempty"`
	TrapMode string `json:"trap_mode,omitempty"`
	// SecretFiles is what the edge does with .git, .env and dumps (BK-TRAP13): jail, notfound, off or "" (automatic,
	// BK-TRAP24). Kept like the decoy.
	SecretFiles string `json:"secret_files,omitempty"`
}

// keepTrap copies the decoy and the answer for sensitive files of the current apps.env into e, so a screen that does
// not touch them never drops them.
func (e *EdgeClient) keepTrap(cur EdgeClient) {
	e.TrapHost, e.TrapMode, e.SecretFiles = cur.TrapHost, cur.TrapMode, cur.SecretFiles
	if e.Mode == "proxies" && cur.Mode == "proxies" && slices.Equal(e.CIDRs, cur.CIDRs) {
		e.Provider = cur.Provider // it was said of these proxies, not of others
	}
}

func edgeFromKV(kv map[string]string) (EdgeClient, error) {
	e := EdgeClient{Mode: kv["POSSESSIO_EDGE_CLIENT_IP"], Proof: kv["POSSESSIO_EDGE_ORIGIN_PROOF"], TrapHost: kv["POSSESSIO_EDGE_TRAP_HOST"],
		TrapMode: kv["POSSESSIO_EDGE_TRAP_MODE"], SecretFiles: kv["POSSESSIO_EDGE_SECRET_FILES"], Provider: kv["POSSESSIO_EDGE_PROVIDER"]}
	if e.Mode == "" {
		e.Mode = "direct"
	}
	if e.Proof == "off" {
		e.Proof = ""
	}
	if v := kv["POSSESSIO_EDGE_PROXY_CIDRS"]; v != "" {
		e.CIDRs = strings.Split(v, ",")
	}
	if v, ok := kv["POSSESSIO_EDGE_PROXY_HOPS"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return e, bad("edge", "hops")
		}
		e.Hops = n
	}
	return e, e.validate()
}

func (e EdgeClient) validate() error {
	if e.TrapHost != "" {
		if ban.ValidTrapHost(e.TrapHost) != nil {
			return bad("edge", "trap host")
		}
	}
	switch e.TrapMode {
	case "", "jail", "static":
	default:
		return bad("edge", "trap mode")
	}
	if e.TrapMode != "" && e.TrapHost == "" {
		return bad("edge", "trap mode")
	}
	switch e.SecretFiles {
	case "", "off", "jail", "notfound":
	default:
		return bad("edge", "secret files")
	}
	if e.Provider != "" && (e.Provider != "cloudflare" || e.Mode == "direct") {
		return bad("edge", "provider")
	}
	switch e.Proof {
	case "", "off":
	case "log", "require":
		if e.Mode != "cloudflare" {
			return bad("edge", "origin proof")
		}
	default:
		return bad("edge", "origin proof")
	}
	switch e.Mode {
	case "direct":
		if len(e.CIDRs) > 0 || e.Hops != 0 {
			return bad("edge", "proxies")
		}
	case "cloudflare":
		if len(e.CIDRs) > 0 || (e.Hops != 0 && e.Hops != 1) {
			return bad("edge", "proxies")
		}
	case "proxies":
		if len(e.CIDRs) < 1 || len(e.CIDRs) > 32 || e.Hops < 0 || e.Hops > 3 {
			return bad("edge", "proxies")
		}
		for _, c := range e.CIDRs {
			p, err := netip.ParsePrefix(c)
			if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Masked() != p {
				return bad("edge", "cidr")
			}
		}
	default:
		return bad("edge", "mode")
	}
	return nil
}

// lines are the apps.env keys of the edge client setting and of the decoy; nothing for the default.
func (e EdgeClient) lines() string {
	out := e.clientLines()
	if e.Provider != "" {
		out += "POSSESSIO_EDGE_PROVIDER=" + e.Provider + "\n"
	}
	if e.TrapHost != "" {
		out += "POSSESSIO_EDGE_TRAP_HOST=" + e.TrapHost + "\n"
		if e.TrapMode == "static" {
			out += "POSSESSIO_EDGE_TRAP_MODE=static\n"
		}
	}
	if e.SecretFiles != "" {
		out += "POSSESSIO_EDGE_SECRET_FILES=" + e.SecretFiles + "\n"
	}
	return out
}

func (e EdgeClient) clientLines() string {
	switch e.Mode {
	case "cloudflare":
		if e.Proof == "log" || e.Proof == "require" {
			return "POSSESSIO_EDGE_CLIENT_IP=cloudflare\nPOSSESSIO_EDGE_ORIGIN_PROOF=" + e.Proof + "\n"
		}
		return "POSSESSIO_EDGE_CLIENT_IP=cloudflare\n"
	case "proxies":
		h := e.Hops
		if h == 0 {
			h = 1
		}
		return fmt.Sprintf("POSSESSIO_EDGE_CLIENT_IP=proxies\nPOSSESSIO_EDGE_PROXY_CIDRS=%s\nPOSSESSIO_EDGE_PROXY_HOPS=%d\n", strings.Join(e.CIDRs, ","), h)
	}
	return ""
}

// readAppsKV reads apps.env into its keys, with the checks of parseApps.
func readAppsKV(text string) (map[string]string, error) {
	kv := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || !appKeyOK(k) || !appValueRe.MatchString(v) {
			return nil, bad("file", "key")
		}
		kv[k] = v
	}
	return kv, nil
}

// validateApps applies the rules of apps.sh.
func validateApps(apps []App) error {
	if len(apps) < 1 || len(apps) > maxApps {
		return bad("file", "count")
	}
	names, prefixes := map[string]bool{}, map[string]bool{}
	for _, a := range apps {
		switch {
		case !appNameRe.MatchString(a.Name):
			return bad(a.Name, "name")
		case !appHostRe.MatchString(a.Host) || len(a.Host) > 253:
			return bad(a.Name, "host")
		case a.Scheme != "http" && a.Scheme != "https":
			return bad(a.Name, "scheme")
		case !appInnerRe.MatchString(a.Internal) || len(a.Internal) > 253:
			return bad(a.Name, "internal")
		case a.Port < 1 || a.Port > 65535:
			return bad(a.Name, "port")
		case !appPrefixRe.MatchString(a.Prefix) || len(a.Prefix) > 200:
			return bad(a.Name, "prefix")
		case names[a.Name]:
			return bad(a.Name, "name_repeated")
		case prefixes[strings.ToLower(a.Host)+a.Prefix]:
			return bad(a.Name, "prefix_repeated")
		}
		// The gate routes by host, then path (apps.sh): a path repeats only on another public address.
		names[a.Name], prefixes[strings.ToLower(a.Host)+a.Prefix] = true, true
		if a.Platform != "" && a.Platform != "iis-aspnet" && a.Platform != "php" {
			return bad(a.Name, "platform")
		}
		if a.BackendHost != "" && !backendHostOK(a.BackendHost) {
			return bad(a.Name, "backend_host")
		}
		if a.BodyLimit != 0 && bodylimit.Check(a.BodyLimit) != nil {
			return bad(a.Name, "body_limit")
		}
		if !idleOK(a.IdleTimeout) {
			return bad(a.Name, "idle_timeout")
		}
		// Second hop (BK-RY31), as apps.sh: block only with the route in enforce.
		switch a.Relay {
		case "", "observe", "off":
		case "block":
			if a.Mode != "enforce" {
				return bad(a.Name, "relay_block_needs_enforce")
			}
		default:
			return bad(a.Name, "relay")
		}
		switch a.Mode {
		case "enforce":
		case "monitor", "off":
			if !appOwnerRe.MatchString(a.Owner) || !appValueRe.MatchString(a.Owner) {
				return bad(a.Name, "owner")
			}
			s, e1 := time.Parse(time.RFC3339, a.SetAt)
			x, e2 := time.Parse(time.RFC3339, a.Expires)
			if e1 != nil || e2 != nil || !strings.HasSuffix(a.SetAt, "Z") || !strings.HasSuffix(a.Expires, "Z") {
				return bad(a.Name, "deadline")
			}
			if d := x.Sub(s); d < 24*time.Hour || d > 30*24*time.Hour {
				return bad(a.Name, "deadline")
			}
		default:
			return bad(a.Name, "mode")
		}
	}
	return nil
}

// backendHostOK applies the rule of apps.sh to POSSESSIO_APP_n_BACKEND_HOST (BK-WAF50).
func backendHostOK(h string) bool {
	m := appBackendHostRe.FindStringSubmatch(h)
	if m == nil || len(h) > 259 {
		return false
	}
	if m[3] != "" {
		p, err := strconv.Atoi(m[3])
		return err == nil && p >= 1 && p <= 65535
	}
	return true
}

// renderApps writes apps.env in the order apps.sh reads it.
func renderApps(apps []App) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Possessio: aplicações protegidas. Aplique com: %s\n", AppsCommand)
	fmt.Fprintf(&b, "POSSESSIO_APPS=%d\n", len(apps))
	for i, a := range apps {
		n := i + 1
		up := a.Scheme + "://" + a.Internal
		if !(a.Scheme == "http" && a.Port == 80) && !(a.Scheme == "https" && a.Port == 443) {
			up += ":" + strconv.Itoa(a.Port)
		}
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_NAME=%s\nPOSSESSIO_APP_%d_HOST=%s\nPOSSESSIO_APP_%d_UPSTREAM=%s\nPOSSESSIO_APP_%d_PREFIX=%s\nPOSSESSIO_APP_%d_MODE=%s\n",
			n, a.Name, n, a.Host, n, up, n, a.Prefix, n, a.Mode)
		if a.Mode != "enforce" {
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_OWNER=%s\nPOSSESSIO_APP_%d_SET_AT=%s\nPOSSESSIO_APP_%d_EXPIRES=%s\n", n, a.Owner, n, a.SetAt, n, a.Expires)
		}
		if a.Platform != "" {
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_PLATFORM=%s\n", n, a.Platform)
		}
		if a.BackendHost != "" {
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_BACKEND_HOST=%s\n", n, a.BackendHost)
		}
		if a.Relay != "" {
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_RELAY=%s\n", n, a.Relay)
		}
		if a.BodyLimit != 0 && a.BodyLimit != bodylimit.Default {
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_BODY_LIMIT=%d\n", n, a.BodyLimit)
		}
		if a.WebSocket {
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_WEBSOCKET=on\n", n)
		}
		if a.IdleTimeout != 0 && a.IdleTimeout != idleDefault {
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_IDLE_TIMEOUT=%d\n", n, a.IdleTimeout)
		}
		if a.ExtraMethods != "" {
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_EXTRA_METHODS=%s\n", n, a.ExtraMethods)
		}
	}
	return b.String()
}

// appInput is one application as the screen sends it.
type appInput struct {
	Name, Host, Scheme, Internal, Prefix, Owner, Platform string
	Port, Days                                            int
	HasPlatform                                           bool // platform sent: set or clear; absent: keep
	// BodyLimit is body_limit in bytes; 0 is the default. HasBodyLimit: sent (set or back to the default); absent: keep.
	BodyLimit    int
	HasBodyLimit bool
	// WebSocket and IdleTimeout (seconds; 0 or 15 is the default), with Has*: sent (set or cleared); absent: keep.
	WebSocket, HasWebSocket bool
	IdleTimeout             int
	HasIdleTimeout          bool
}

// parseAppsInput reads the preview body strictly (go/jsonstrict: no duplicate member, no unknown field,
// exact types): {"apps":[{name, host, scheme, internal, port, prefix[, owner][, days][, platform][, body_limit][, websocket][, idle_timeout]}]}.
// body_limit is an integer number of bytes, 0 for the default; its range is checked with the rest of the list, so an
// out-of-range value comes back as "apps: <app> body_limit" with the range on the screen.
func parseAppsInput(text string) ([]appInput, error) {
	root, err := jsonstrict.ParseObject(text)
	if err != nil {
		return nil, err
	}
	raw, ok := root["apps"].([]any)
	if !ok || len(root) != 1 {
		return nil, errors.New("apps: body")
	}
	return appsFromList(raw)
}

// appsFromList reads the list of applications of a strict body.
func appsFromList(raw []any) ([]appInput, error) {
	if len(raw) > maxApps {
		return nil, errors.New("apps: body")
	}
	out := make([]appInput, 0, len(raw))
	for _, it := range raw {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, errors.New("apps: item")
		}
		var a appInput
		str := map[string]*string{"name": &a.Name, "host": &a.Host, "scheme": &a.Scheme, "internal": &a.Internal, "prefix": &a.Prefix, "owner": &a.Owner,
			"platform": &a.Platform}
		num := map[string]*int{"port": &a.Port, "days": &a.Days}
		for k, v := range m {
			switch {
			case str[k] != nil:
				s, ok := v.(string)
				if !ok {
					return nil, errors.New("apps: " + k)
				}
				*str[k] = s
			case num[k] != nil:
				n, ok := v.(int64)
				if !ok || n < 0 || n > 65535 {
					return nil, errors.New("apps: " + k)
				}
				*num[k] = int(n)
			case k == "body_limit":
				// An integer only; up to 8 digits so the range check sees the value, not an overflow.
				n, ok := v.(int64)
				if !ok || n < 0 || n > 99_999_999 {
					return nil, errors.New("apps: " + k)
				}
				a.BodyLimit, a.HasBodyLimit = int(n), true
			case k == "websocket":
				b, ok := v.(bool)
				if !ok {
					return nil, errors.New("apps: " + k)
				}
				a.WebSocket, a.HasWebSocket = b, true
			case k == "idle_timeout":
				// An integer only; up to 2 digits so the range check (5..60) sees the value.
				n, ok := v.(int64)
				if !ok || n < 0 || n > 99 {
					return nil, errors.New("apps: " + k)
				}
				a.IdleTimeout, a.HasIdleTimeout = int(n), true
			default:
				return nil, errors.New("apps: unknown field " + k)
			}
		}
		for _, k := range []string{"name", "host", "scheme", "internal", "port", "prefix"} {
			if _, has := m[k]; !has {
				return nil, errors.New("apps: missing " + k)
			}
		}
		_, a.HasPlatform = m["platform"]
		out = append(out, a)
	}
	return out, nil
}

func (s *Server) currentApps() ([]App, error) {
	if s.cfg.AppsFile == "" {
		return nil, errNotConfigured
	}
	raw, err := readCapped(s.cfg.AppsFile, appsFileMax)
	if err != nil {
		return nil, err
	}
	return parseApps(string(raw))
}

var errNotConfigured = errors.New("console: not configured")

// currentEdge reads the edge client setting of apps.env (direct when absent).
func (s *Server) currentEdge() (EdgeClient, error) {
	if s.cfg.AppsFile == "" {
		return EdgeClient{Mode: "direct"}, errNotConfigured
	}
	raw, err := readCapped(s.cfg.AppsFile, appsFileMax)
	if err != nil {
		return EdgeClient{Mode: "direct"}, err
	}
	kv, err := readAppsKV(string(raw))
	if err != nil {
		return EdgeClient{Mode: "direct"}, err
	}
	return edgeFromKV(kv)
}

// modesInForce maps route id to the mode the gate applies now (bundle or gate configuration).
func (s *Server) modesInForce() (string, map[string]string) {
	src, _, pol, _, err := s.currentPolicy()
	out := map[string]string{}
	if err != nil {
		return "", out
	}
	routes, _ := pol["routes"].([]any)
	for _, r := range routes {
		m, _ := r.(map[string]any)
		id, _ := m["id"].(string)
		mode, _ := m["mode"].(string)
		if mode == "" {
			mode = "enforce"
		}
		if id != "" {
			out[id] = mode
		}
	}
	return src, out
}

func (s *Server) appsView(w http.ResponseWriter, r *http.Request, _ string) {
	apps, err := s.currentApps()
	if errors.Is(err, errNotConfigured) {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"configured": true, "error": "unreadable"})
		return
	}
	src, modes := s.modesInForce()
	type row struct {
		App
		InForce string `json:"in_force"` // "" = the gate has no route for it yet
	}
	rows := make([]row, 0, len(apps))
	for _, a := range apps {
		rows = append(rows, row{a, modes[a.Name]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": true, "apps": rows, "policy_source": src, "command": AppsCommand, "max_apps": maxApps})
}

// appsPreview checks a new list and returns the file, the command and what changes. Modes of existing
// applications stay as they are (they change through Protections, signed); a new one starts in monitor
// with an owner and a deadline, as the installer does.
func (s *Server) appsPreview(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	list, err := parseAppsInput(string(body))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	next, changes, err := s.planApps(list)
	if errors.Is(err, errAppsFile) {
		fail(w, http.StatusConflict, "apps_file")
		return
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.audit("apps_prepared", op, "ok", strconv.Itoa(len(changes))+" change(s)")
	for _, c := range changes { // BK-UL07: each body limit change is its own line in the audit trail
		if rest, ok := strings.CutPrefix(c, "change "); ok && strings.Contains(rest, " body_limit: ") {
			s.audit("apps_body_limit", op, "ok", strings.Replace(rest, " body_limit: ", " ", 1))
		}
		// BK-WS06: each WebSocket or idle timeout change is its own line too, "<app> websocket off -> on".
		for _, f := range []string{"websocket", "idle_timeout"} {
			if rest, ok := strings.CutPrefix(c, "change "); ok && strings.Contains(rest, " "+f+": ") {
				s.audit("apps_edge_option", op, "ok", strings.Replace(rest, " "+f+": ", " "+f+" ", 1))
			}
		}
	}
	edge, _ := s.currentEdge()    // the edge client setting stays as it is; it changes in the ban screen (S-0052)
	ch, _ := s.currentChallenge() // and the challenge stays as it is; it changes in the setup assistant (BK-CO32)
	writeJSON(w, http.StatusOK, map[string]any{"changes": changes, "file": renderApps(next) + edge.lines() + ch.lines(), "command": AppsCommand,
		"limits": limitsOf(next)})
}

var errAppsFile = errors.New("apps_file")

// planApps turns the screen's list into the next applications and what changes; existing applications keep their
// mode and deadline (modes change on Protections), a new one starts in monitor with an owner and 1 to 30 days.
// errAppsFile: the current apps.env cannot be read; an *appsError (message "apps: <app> <field>"): the list is refused.
func (s *Server) planApps(list []appInput) ([]App, []string, error) {
	cur, err := s.currentApps()
	if err != nil {
		return nil, nil, errAppsFile
	}
	old := map[string]App{}
	for _, a := range cur {
		old[a.Name] = a
	}
	now := s.cfg.Now().UTC().Truncate(time.Second)
	next := make([]App, 0, len(list))
	for _, x := range list {
		a := App{Name: x.Name, Host: x.Host, Scheme: x.Scheme, Internal: x.Internal, Port: x.Port, Prefix: x.Prefix}
		if o, ok := old[x.Name]; ok {
			a.Mode, a.Owner, a.SetAt, a.Expires, a.Platform, a.BackendHost, a.Relay, a.BodyLimit = o.Mode, o.Owner, o.SetAt, o.Expires, o.Platform, o.BackendHost, o.Relay, o.BodyLimit
			a.WebSocket, a.IdleTimeout, a.ExtraMethods = o.WebSocket, o.IdleTimeout, o.ExtraMethods
		} else {
			days := x.Days
			if days == 0 {
				days = 14
			}
			if days < 1 || days > 30 {
				return nil, nil, bad(x.Name, "deadline")
			}
			a.Mode, a.Owner = "monitor", x.Owner
			a.SetAt, a.Expires = now.Format(time.RFC3339), now.Add(time.Duration(days)*24*time.Hour).Format(time.RFC3339)
		}
		if x.HasPlatform {
			a.Platform = x.Platform
		}
		if x.HasBodyLimit {
			a.BodyLimit = x.BodyLimit
		}
		if a.BodyLimit == bodylimit.Default {
			a.BodyLimit = 0 // the default is not written
		}
		if x.HasWebSocket {
			a.WebSocket = x.WebSocket
		}
		if x.HasIdleTimeout {
			a.IdleTimeout = x.IdleTimeout
		}
		if a.IdleTimeout == idleDefault {
			a.IdleTimeout = 0
		}
		next = append(next, a)
	}
	if err := validateApps(next); err != nil {
		var ae *appsError
		if errors.As(err, &ae) {
			return nil, nil, ae
		}
		return nil, nil, bad("file", "invalid")
	}
	var changes []string
	seen := map[string]bool{}
	for _, a := range next {
		seen[a.Name] = true
		o, ok := old[a.Name]
		switch {
		case !ok:
			changes = append(changes, "add "+a.Name)
		default:
			for _, f := range []struct{ k, a, b string }{{"host", o.Host, a.Host}, {"internal", fmt.Sprintf("%s://%s:%d", o.Scheme, o.Internal, o.Port),
				fmt.Sprintf("%s://%s:%d", a.Scheme, a.Internal, a.Port)}, {"prefix", o.Prefix, a.Prefix}, {"platform", o.Platform, a.Platform},
				{"body_limit", strconv.Itoa(bodylimit.OrDefault(o.BodyLimit)), strconv.Itoa(bodylimit.OrDefault(a.BodyLimit))},
				{"websocket", onOff(o.WebSocket), onOff(a.WebSocket)},
				{"idle_timeout", strconv.Itoa(idleOrDefault(o.IdleTimeout)), strconv.Itoa(idleOrDefault(a.IdleTimeout))}} {
				if f.a != f.b {
					changes = append(changes, "change "+a.Name+" "+f.k+": "+f.a+" -> "+f.b)
				}
			}
		}
	}
	for _, o := range cur {
		if !seen[o.Name] {
			changes = append(changes, "remove "+o.Name)
		}
	}
	return next, changes, nil
}

// AppLimit is what a body limit means for one application, for the screen to show before the admin applies the file
// (BK-UL07). Warnings are codes the screen turns into plain text: text_over_waf (a text body near the limit overruns
// the WAF's time and gets 504), binary_over_waf, above_default (the edge holds more per connection for every
// application: the listener and the HTTP/2 window follow the largest limit).
type AppLimit struct {
	Name     string         `json:"name"`
	Cost     bodylimit.Cost `json:"cost"`
	Warnings []string       `json:"warnings"`
}

// Limits is the edge-wide effect of the list: the listener buffer and the HTTP/2 stream window are the largest limit,
// and the streams per connection fall with it (bodylimit.H2Streams, as apps.sh writes).
type Limits struct {
	Apps       []AppLimit `json:"apps"`
	Largest    int        `json:"largest"`
	H2Streams  int        `json:"h2_streams"`
	Min        int        `json:"min"`
	Max        int        `json:"max"`
	Default    int        `json:"default"`
	WAFTextMax int        `json:"waf_text_max"`
}

func limitsOf(apps []App) Limits {
	l := Limits{Largest: bodylimit.Default, Min: bodylimit.Min, Max: bodylimit.Max, Default: bodylimit.Default, WAFTextMax: bodylimit.WAFTextBudget}
	for _, a := range apps {
		l.Largest = max(l.Largest, bodylimit.OrDefault(a.BodyLimit))
	}
	l.H2Streams = bodylimit.H2Streams(l.Largest)
	for _, a := range apps {
		c := bodylimit.CostOf(a.BodyLimit)
		w := []string{}
		if c.TextOverWAF {
			w = append(w, "text_over_waf")
		}
		if c.BinaryOverWAF {
			w = append(w, "binary_over_waf")
		}
		if c.Limit > bodylimit.Default {
			w = append(w, "above_default")
		}
		l.Apps = append(l.Apps, AppLimit{Name: a.Name, Cost: c, Warnings: w})
	}
	return l
}
