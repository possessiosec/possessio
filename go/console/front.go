// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/ban"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Protection in front (S-0052, BK-CO30): an optional service in front of the edge (CDN, DDoS and a first WAF),
// generic over providers, Cloudflare first. The operator picks none, a listed provider or other proxies; the console
// prepares the edge lines of apps.env (who may connect to the edge and whose client address header is believed),
// cloudflare.env for the proof of origin and the nginx realip snippet, and shows the state of the provider's official
// address list that deploy/container/provider.sh keeps updated on the server (-providers-dir, read-only). As in every
// other screen, the console never writes on the server and never sees a token.

// Front commands, run by an admin on the server.
const (
	ProviderUpdateCommand = "sudo /opt/possessio/current/deploy/container/provider.sh update"
	ProviderStatusCommand = "/opt/possessio/current/deploy/container/provider.sh status"
)

// frontInput is the preview body: provider (none, a key of ban.Providers, or proxies), the proxies' IPv4 ranges and
// hops for "proxies", the proof of origin and the zone for Cloudflare.
type frontInput struct {
	Provider string
	Proxies  []string
	Hops     int
	Proof    string
	Zone     string
}

func parseFrontInput(text string) (frontInput, error) {
	root, err := jsonstrict.ParseObject(text)
	if err != nil {
		return frontInput{}, err
	}
	return frontFromMap(root)
}

// frontFromMap reads the front choice of a strict body.
func frontFromMap(root map[string]any) (frontInput, error) {
	var in frontInput
	for k, v := range root {
		switch k {
		case "provider", "origin_proof", "zone":
			x, ok := v.(string)
			if !ok || len(x) > 64 {
				return in, errors.New("front: " + k)
			}
			switch k {
			case "provider":
				in.Provider = x
			case "origin_proof":
				in.Proof = x
			default:
				in.Zone = x
			}
		case "hops":
			n, ok := v.(int64)
			if !ok || n < 0 || n > 3 {
				return in, errors.New("front: hops")
			}
			in.Hops = int(n)
		case "proxies":
			arr, ok := v.([]any)
			if !ok || len(arr) > 32 {
				return in, errors.New("front: proxies")
			}
			for _, it := range arr {
				x, ok := it.(string)
				if !ok || len(x) > 64 {
					return in, errors.New("front: proxies")
				}
				in.Proxies = append(in.Proxies, x)
			}
		default:
			return in, errors.New("front: unknown field " + k) // a "token" included
		}
	}
	if _, ok := root["provider"]; !ok {
		return in, errors.New("front: missing provider")
	}
	if in.Proof == "off" {
		in.Proof = ""
	}
	return in, nil
}

// edge maps the choice to the apps.env setting the installer understands.
func (in frontInput) edge() (EdgeClient, error) {
	switch in.Provider {
	case "none":
		if len(in.Proxies) > 0 || in.Proof != "" {
			return EdgeClient{}, bad("front", "none")
		}
		return EdgeClient{Mode: "direct"}, nil
	case "proxies":
		h := in.Hops
		if h == 0 {
			h = 1
		}
		e := EdgeClient{Mode: "proxies", CIDRs: in.Proxies, Hops: h}
		if in.Proof != "" {
			return e, bad("front", "origin proof")
		}
		return e, e.validate()
	}
	if in.Provider == "cloudflare" {
		if len(in.Proxies) > 0 {
			return EdgeClient{}, bad("front", "proxies")
		}
		e := EdgeClient{Mode: "cloudflare", Proof: in.Proof}
		return e, e.validate()
	}
	return EdgeClient{}, bad("front", "provider")
}

func providerOf(e EdgeClient) string {
	switch e.Mode {
	case "cloudflare":
		return "cloudflare"
	case "proxies":
		return "proxies"
	}
	return "none"
}

// realIP is the nginx snippet for the same choice, rendered by go/ban like the one ban.sh installs.
func realIP(e EdgeClient) string {
	s := ban.Settings{NginxClientIP: e.Mode, NginxHeader: "x-forwarded-for"}
	switch e.Mode {
	case "cloudflare":
		s.NginxHeader = "cf-connecting-ip"
	case "proxies":
		for _, c := range e.CIDRs {
			if p, err := netip.ParsePrefix(c); err == nil {
				s.NginxProxies = append(s.NginxProxies, p)
			}
		}
	}
	return s.NginxRealIP()
}

// listState is what provider.sh recorded: the updated list (ranges counted) and its last check.
type listState struct {
	Source  string `json:"source"` // updated: the list on the server; embedded: the one shipped with the release
	Ranges  int    `json:"ranges"`
	Checked string `json:"checked,omitempty"`
	Result  string `json:"result,omitempty"` // changed, unchanged, held, failed
	Stale   bool   `json:"stale,omitempty"`  // no successful check for more than 3 days
	Error   string `json:"error,omitempty"`
}

func (s *Server) providerList(name string, now time.Time) listState {
	st := listState{Source: "embedded", Ranges: len(ban.CloudflareRanges())}
	if s.cfg.ProvidersDir == "" {
		return st
	}
	if ps, err := ban.LoadRanges(ban.Providers[name], filepath.Join(s.cfg.ProvidersDir, name+"-ips.txt")); err != nil {
		st.Error = "unreadable"
	} else if ps != nil {
		st.Source, st.Ranges = "updated", len(ps)
	}
	raw, err := readCapped(filepath.Join(s.cfg.ProvidersDir, "status"), 4<<10)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			st.Error = "unreadable"
		}
		return st
	}
	for _, f := range strings.Fields(string(raw)) {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "checked":
			if t, perr := time.Parse(time.RFC3339, v); perr == nil {
				st.Checked = t.UTC().Format(time.RFC3339)
				st.Stale = now.Sub(t) > 72*time.Hour
			}
		case "result":
			switch v {
			case "changed", "unchanged", "held", "failed":
				st.Result = v
			}
		}
	}
	if st.Result == "held" || st.Result == "failed" {
		st.Stale = true
	}
	return st
}

func (s *Server) frontView(w http.ResponseWriter, r *http.Request, _ string) {
	edge, err := s.currentEdge()
	out := map[string]any{"configured": !errors.Is(err, errNotConfigured), "edge": edge, "provider": providerOf(edge),
		"update_command": ProviderUpdateCommand, "status_command": ProviderStatusCommand}
	if err != nil && !errors.Is(err, errNotConfigured) {
		out["error"] = "unreadable"
	}
	var ps []map[string]any
	for _, name := range []string{"cloudflare"} {
		p := ban.Providers[name]
		ps = append(ps, map[string]any{"name": p.Name, "label": p.Label, "header": p.Header, "urls": p.URLs,
			"list": s.providerList(name, s.cfg.Now())})
	}
	out["providers"] = ps
	if set, ok := s.currentBan(); ok {
		out["zone"] = set.Zone
	}
	writeJSON(w, http.StatusOK, out)
}

// currentBan is the server's ban.env when it is configured, readable and applied.
func (s *Server) currentBan() (ban.Settings, bool) {
	if s.cfg.BanFile == "" {
		return ban.Settings{}, false
	}
	raw, err := readCapped(s.cfg.BanFile, 64<<10)
	if err != nil || !hasKeys(string(raw)) {
		return ban.Settings{}, false
	}
	set, err := ban.ParseEnv(string(raw))
	return set, err == nil
}

// frontPreview checks the choice and returns the new apps.env (same applications) when the edge setting changes,
// cloudflare.env for the proof of origin, the nginx realip snippet, the commands and the warnings.
func (s *Server) frontPreview(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	in, err := parseFrontInput(string(body))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	edge, err := in.edge()
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, "front: "+in.Provider)
		return
	}
	apps, aerr := s.currentApps()
	if aerr != nil {
		fail(w, http.StatusConflict, "apps_file")
		return
	}
	warnings := []string{}
	if cur, cerr := s.currentEdge(); cerr == nil {
		edge.keepTrap(cur) // this screen does not touch the decoy (S-0066)
	}
	out := map[string]any{"realip": realIP(edge), "edge_lines": edge.lines()}
	if cur, cerr := s.currentEdge(); cerr != nil || cur.Mode != edge.Mode || cur.lines() != edge.lines() {
		ch, _ := s.currentChallenge() // the challenge lines stay as they are (BK-CO32)
		out["apps_file"] = renderApps(apps) + edge.lines() + ch.lines()
		out["apps_command"] = AppsCommand
	} else {
		out["unchanged"] = true
	}
	switch edge.Mode {
	case "cloudflare":
		out["update_command"] = ProviderUpdateCommand
		out["status_command"] = ProviderStatusCommand
		if edge.Proof == "" {
			warnings = append(warnings, "origin_shared") // Cloudflare's ranges serve every Cloudflare customer
		}
		cf := ban.CFSettings{Zone: strings.ToLower(strings.TrimSpace(in.Zone))}
		for _, a := range apps {
			cf.Hosts = append(cf.Hosts, strings.ToLower(a.Host))
		}
		if cf.Validate() == nil {
			out["cloudflare_file"] = cf.RenderCFEnv()
			out["cloudflare_command"] = ban.OriginCommand
			out["cloudflare_token_command"] = ban.OriginAuthCmd
		} else if edge.Proof != "" || in.Zone != "" {
			warnings = append(warnings, "origin_zone")
		}
		if st := s.providerList("cloudflare", s.cfg.Now()); st.Stale || st.Error != "" {
			warnings = append(warnings, "list_stale")
		}
	case "proxies":
		warnings = append(warnings, "proxies_manual") // their ranges are typed here and kept up to date by hand
	}
	if edge.Mode != "direct" {
		warnings = append(warnings, "close_origin") // the server's firewall should also accept 80/443 only from the provider
	}
	if set, ok := s.currentBan(); ok {
		if set.Nginx && set.NginxClientIP != edge.Mode {
			warnings = append(warnings, "ban_nginx") // the ban screen's nginx setting says something else
		}
		if set.Cloudflare && edge.Mode == "direct" {
			warnings = append(warnings, "ban_cloudflare") // banning at Cloudflare while clients do not come through it
		}
	}
	out["warnings"] = warnings
	s.audit("front_prepared", op, "ok", "provider="+in.Provider+" origin_proof="+orOff(edge.Proof))
	writeJSON(w, http.StatusOK, out)
}
