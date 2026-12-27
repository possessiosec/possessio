// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"errors"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"possessiosec.com/possessio/go/ban"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Attacker blocking (S-0052, BK-CO29): the console shows the ban.env of the server (-ban-file, read-only) and the
// edge client address setting of apps.env, and prepares new ones with the rules of go/ban, which deploy/container
// ban.sh and possessio-cfban apply. Like protected applications, the console never writes the files, never talks
// to fail2ban nor to Cloudflare, and never sees the Cloudflare token: the admin writes it on the server with
// `ban.sh token` (BK-BAN02). A console that is taken over can at most prepare a file an admin has to apply.

func (s *Server) banView(w http.ResponseWriter, r *http.Request, _ string) {
	out := map[string]any{"configured": s.cfg.BanFile != "", "command": ban.Command, "token_command": ban.AuthCommand,
		"token_path": ban.AuthFile, "cloudflare_ranges": len(ban.CloudflareRanges())}
	set := ban.Defaults()
	if s.cfg.BanFile != "" {
		raw, err := readCapped(s.cfg.BanFile, 64<<10)
		switch {
		case err == nil && !hasKeys(string(raw)):
			out["exists"] = false // the placeholder the installer writes: nothing applied yet
		case err == nil:
			cur, perr := ban.ParseEnv(string(raw))
			if perr != nil {
				out["error"] = "unreadable"
			} else {
				set = cur
				out["exists"] = true
			}
		case errors.Is(err, fs.ErrNotExist):
			out["exists"] = false
		default:
			out["error"] = "unreadable"
		}
	}
	out["settings"] = settingsJSON(set)
	// BK-BAN33, BK-BAN36: the ban.env in force bans on the whole zone; say so on the screen, not only in the helper's
	// output. A file written before the scope existed gets its own line (it stays on the zone until it is prepared
	// again). The fallback of a hosts ban (no room, a failing custom rule) happens at ban time on the server; the
	// console never talks to Cloudflare, so the scope note says where it shows (fail2ban's log, ban.sh sync).
	var warnings []string
	if out["exists"] == true && set.Cloudflare && set.Scope == ban.ScopeZone {
		if set.ScopeImplicit {
			warnings = append(warnings, "zone_implicit")
		} else {
			warnings = append(warnings, "zone_wide")
		}
	}
	out["warnings"] = warnings
	edge, err := s.currentEdge()
	out["apps_configured"] = !errors.Is(err, errNotConfigured)
	out["edge_client"] = edge
	out["trap_command"], out["trap_token_command"] = ban.TrapCommand, ban.TrapAuthCmd
	out["trap_suggest"] = s.trapSuggest()
	writeJSON(w, http.StatusOK, out)
}

// trapSuggest is the console's preview of decoy names (BK-TRAP21): niche and language from the application names
// only, since the console never talks to the applications; the command on the server also reads their pages and asks
// the zone which names exist. nil when there is no application yet.
func (s *Server) trapSuggest() map[string]any {
	apps, err := s.currentApps()
	if err != nil || len(apps) == 0 {
		return nil
	}
	var c ban.TrapClues
	for _, a := range apps {
		c.AppNames = append(c.AppNames, a.Name)
		c.AppHosts = append(c.AppHosts, a.Host)
	}
	sg, err := ban.SuggestTrapNames(c, ban.GuessDomain(c.AppHosts), 5, nil)
	if err != nil {
		return nil
	}
	return map[string]any{"sector": sg.Sector, "lang": sg.Lang, "hosts": sg.Hosts, "command": ban.TrapSuggestCmd}
}

func hasKeys(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			return true
		}
	}
	return false
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func settingsJSON(s ban.Settings) map[string]any {
	return map[string]any{"edge": s.Edge, "nginx": s.Nginx, "nginx_log": s.NginxLog, "jails": append([]string{}, s.Jails...),
		"maxretry": s.MaxRetry, "findtime": s.FindTime, "bantime": s.BanTime, "local": s.Local, "cloudflare": s.Cloudflare, "app_api": s.AppAPI,
		"zone": s.Zone, "mode": s.Mode, "ignore": prefixStrings(s.Ignore), "nginx_client_ip": s.NginxClientIP,
		"nginx_header": s.NginxHeader, "nginx_proxies": prefixStrings(s.NginxProxies), "trap": s.Trap, "trap_bantime": s.TrapBanTime,
		"cf_scope": s.Scope, "cf_hosts": append([]string{}, s.CFHosts...), "cf_scope_implicit": s.ScopeImplicit}
}

// trapInput is the decoy subdomain part of the ban preview (S-0066): the name, how the edge answers it and the
// public IPv4 address of the edge its DNS record points at. Set says the body carried trap_host at all; without it
// the decoy of the current apps.env stays as it is.
type trapInput struct {
	Set                bool
	Host, Mode, Target string
}

// parseBanInput reads the preview body strictly (go/jsonstrict): every field of settingsJSON plus edge_client_ip,
// edge_proxies, edge_hops and the decoy (trap_host, trap_mode, trap_target); an unknown field (a "token", for one)
// is refused. Without cf_scope a new preparation limits the Cloudflare ban to host names (BK-BAN33).
func parseBanInput(text string) (ban.Settings, EdgeClient, trapInput, error) {
	var s ban.Settings
	var e EdgeClient
	var t trapInput
	s.TrapBanTime = ban.TrapBanDefault
	root, err := jsonstrict.ParseObject(text)
	if err != nil {
		return s, e, t, err
	}
	bools := map[string]*bool{"edge": &s.Edge, "nginx": &s.Nginx, "local": &s.Local, "cloudflare": &s.Cloudflare, "app_api": &s.AppAPI, "trap": &s.Trap}
	strs := map[string]*string{"nginx_log": &s.NginxLog, "zone": &s.Zone, "mode": &s.Mode, "nginx_client_ip": &s.NginxClientIP,
		"nginx_header": &s.NginxHeader, "edge_client_ip": &e.Mode, "edge_origin_proof": &e.Proof, "trap_host": &t.Host, "trap_mode": &t.Mode,
		"trap_target": &t.Target, "cf_scope": &s.Scope}
	ints := map[string]*int{"maxretry": &s.MaxRetry, "findtime": &s.FindTime, "bantime": &s.BanTime, "edge_hops": &e.Hops, "trap_bantime": &s.TrapBanTime}
	lists := map[string]int{"jails": 64, "ignore": 64, "nginx_proxies": 64, "edge_proxies": 64, "cf_hosts": 253} // longest item
	items := map[string]int{"cf_hosts": ban.MaxCFHosts}                                                          // most items; the other lists keep 32
	got := map[string][]string{}
	for k, v := range root {
		switch {
		case bools[k] != nil:
			b, ok := v.(bool)
			if !ok {
				return s, e, t, errors.New("ban: " + k)
			}
			*bools[k] = b
		case strs[k] != nil:
			x, ok := v.(string)
			if !ok || len(x) > 256 {
				return s, e, t, errors.New("ban: " + k)
			}
			*strs[k] = x
		case ints[k] != nil:
			n, ok := v.(int64)
			if !ok || n < 0 || n > math.MaxInt32 { // cabe em int de 32 bits: a conversão abaixo nunca trunca
				return s, e, t, errors.New("ban: " + k)
			}
			*ints[k] = int(n)
		case lists[k] > 0:
			arr, ok := v.([]any)
			most := 32
			if n := items[k]; n > 0 {
				most = n
			}
			if !ok || len(arr) > most {
				return s, e, t, errors.New("ban: " + k)
			}
			for _, it := range arr {
				x, ok := it.(string)
				if !ok || len(x) > lists[k] {
					return s, e, t, errors.New("ban: " + k)
				}
				got[k] = append(got[k], x)
			}
		default:
			return s, e, t, errors.New("ban: unknown field " + k)
		}
	}
	for _, k := range []string{"edge", "nginx", "local", "cloudflare", "maxretry", "findtime", "bantime", "nginx_client_ip", "edge_client_ip"} {
		if _, ok := root[k]; !ok {
			return s, e, t, errors.New("ban: missing " + k)
		}
	}
	s.Jails = got["jails"]
	s.CFHosts = got["cf_hosts"]
	if s.Scope == "" {
		s.Scope = ban.ScopeHosts
	}
	e.CIDRs = got["edge_proxies"]
	if s.Ignore, err = ban.ParsePrefixList(strings.Join(got["ignore"], ","), ","); err != nil {
		return s, e, t, errors.New("ban: ignore")
	}
	if s.NginxProxies, err = ban.ParsePrefixList(strings.Join(got["nginx_proxies"], ","), ","); err != nil {
		return s, e, t, errors.New("ban: nginx_proxies")
	}
	if s.Mode == "" {
		s.Mode = "block"
	}
	if s.NginxHeader == "" {
		s.NginxHeader = "cf-connecting-ip"
	}
	if e.Mode != "proxies" {
		e.Hops = 0
	}
	if e.Proof == "off" {
		e.Proof = ""
	}
	_, t.Set = root["trap_host"]
	return s, e, t, nil
}

// banPreview checks new settings and returns ban.env, the files it renders, the commands and the warnings. When the
// edge client setting changes, it also returns the new apps.env (same applications) and its command.
func (s *Server) banPreview(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	set, edge, trap, err := parseBanInput(string(body))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	// Hosts scope (BK-BAN33): without names typed in, the ban covers the public names of the protected applications.
	if set.Cloudflare && set.Scope == ban.ScopeHosts && len(set.CFHosts) == 0 {
		if apps, aerr := s.currentApps(); aerr == nil {
			seen := map[string]bool{}
			for _, a := range apps {
				if h := strings.ToLower(a.Host); !seen[h] {
					seen[h] = true
					set.CFHosts = append(set.CFHosts, h)
				}
			}
		}
	}
	if err := set.Validate(); err != nil {
		var se *ban.ErrSettings
		reason := "invalid"
		if errors.As(err, &se) {
			reason = "ban: " + se.Field
		}
		fail(w, http.StatusUnprocessableEntity, reason)
		return
	}
	cur, curErr := s.currentEdge()
	edge.SecretFiles = cur.SecretFiles
	if trap.Set {
		edge.TrapHost, edge.TrapMode = strings.ToLower(trap.Host), trap.Mode
		if edge.TrapMode == "jail" {
			edge.TrapMode = "" // the default
		}
	} else if curErr == nil {
		edge.keepTrap(cur)
	}
	if err := edge.validate(); err != nil {
		fail(w, http.StatusUnprocessableEntity, "edge: client ip")
		return
	}
	var warnings []string
	if set.AppAPI && set.Edge && set.Local {
		warnings = append(warnings, "app_api_local") // a local ban of a carrier address still blocks everyone behind it at the edge
	}
	if set.Cloudflare && set.Edge && edge.Mode == "direct" {
		warnings = append(warnings, "edge_direct") // behind Cloudflare the edge would see Cloudflare, which is never banned
	}
	if set.Cloudflare && set.Nginx && set.NginxClientIP == "direct" {
		warnings = append(warnings, "nginx_direct")
	}
	if set.Cloudflare && set.Nginx && set.NginxClientIP == "cloudflare" {
		warnings = append(warnings, "origin_open") // the nginx origin must only accept Cloudflare
	}
	if set.Cloudflare && set.Scope == ban.ScopeZone {
		warnings = append(warnings, "zone_wide") // a ban blocks every host name of the zone
	}
	if edge.Mode == "cloudflare" && edge.Proof == "" {
		warnings = append(warnings, "origin_shared") // Cloudflare's ranges serve every Cloudflare customer
	}
	if set.Trap && edge.TrapHost == "" {
		warnings = append(warnings, "trap_no_host") // the decoy jail waits for a decoy name on the edge
	}
	if edge.TrapHost != "" && edge.Mode != "cloudflare" {
		warnings = append(warnings, "trap_edge_direct") // behind Cloudflare the edge would log Cloudflare, which is never banned
	}
	out := map[string]any{"file": set.RenderEnv(), "files": set.Files(), "command": ban.Command, "token_command": ban.AuthCommand,
		"warnings": warnings}
	// Proof of origin (stage 3 of cloudflare.md): cloudflare.env with the zone and the applications' public names;
	// the admin applies it with cloudflare.sh before the edge starts checking (BK-BAN19, BK-CO29).
	if edge.Mode == "cloudflare" {
		if apps, aerr := s.currentApps(); aerr == nil {
			cf := ban.CFSettings{Zone: set.Zone}
			for _, a := range apps {
				cf.Hosts = append(cf.Hosts, strings.ToLower(a.Host))
			}
			if cf.Validate() == nil {
				out["cloudflare_file"] = cf.RenderCFEnv()
				out["cloudflare_command"] = ban.OriginCommand
				out["cloudflare_token_command"] = ban.OriginAuthCmd
			} else {
				warnings = append(warnings, "origin_zone")
				out["warnings"] = warnings
			}
		}
	}
	// Decoy subdomain (S-0066): cloudflare-trap.env with the zone, the name and the edge address; the admin applies it
	// with cloudflare.sh trap apply after apps.env, so the edge already sends the name to the deception zone.
	if edge.TrapHost != "" && set.Zone != "" && trap.Target != "" {
		if apps, aerr := s.currentApps(); aerr == nil {
			for _, a := range apps {
				if strings.EqualFold(a.Host, edge.TrapHost) {
					fail(w, http.StatusUnprocessableEntity, "trap: host is an application")
					return
				}
			}
		}
		a, perr := netip.ParseAddr(trap.Target)
		ts := ban.TrapSettings{Zone: set.Zone, Host: edge.TrapHost, Target: a}
		if perr != nil || ts.Validate() != nil {
			fail(w, http.StatusUnprocessableEntity, "trap: target")
			return
		}
		out["trap_file"] = ts.RenderTrapEnv()
		out["trap_command"] = ban.TrapCommand
		out["trap_token_command"] = ban.TrapAuthCmd
	}
	if curErr == nil && (cur.Mode != edge.Mode || cur.lines() != edge.lines()) {
		apps, aerr := s.currentApps()
		if aerr != nil {
			fail(w, http.StatusConflict, "apps_file")
			return
		}
		ch, _ := s.currentChallenge() // the challenge lines stay as they are (BK-CO32)
		out["apps_file"] = renderApps(apps) + edge.lines() + ch.lines()
		out["apps_command"] = AppsCommand
	} else if curErr != nil && (edge.Mode != "direct" || edge.TrapHost != "") {
		fail(w, http.StatusConflict, "apps_file")
		return
	}
	s.audit("ban_prepared", op, "ok", "cloudflare="+strconv.FormatBool(set.Cloudflare)+" cf_scope="+set.Scope+" edge_client="+edge.Mode+" origin_proof="+orOff(edge.Proof)+" trap="+strconv.FormatBool(edge.TrapHost != ""))
	writeJSON(w, http.StatusOK, out)
}

func orOff(s string) string {
	if s == "" {
		return "off"
	}
	return s
}
