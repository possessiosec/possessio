// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

// possessio-cfban trap: the decoy subdomain (S-0066, spec/suite/edge-trap.md).
//
//	trap check   cloudflare-trap.env is valid (and, with -apps, the edge serves the same decoy name)
//	trap apply   create or fix the one proxied A record of the decoy (never touches a record Possessio did not create)
//	trap status  "missing", "ready (record_id=...)" or "wrong: ..."; exit 0 only when ready
//	trap off     remove the record (only the one carrying the Possessio comment)
//	trap suggest names that fit the niche and the language of the protected applications (trapsuggest.go)
//
// Flags: -env (/etc/possessio/cloudflare-trap.env), -token (/etc/possessio/secrets/cloudflare-trap.token, Zone · DNS
// · Edit, this zone only), -apps (apps.env whose POSSESSIO_EDGE_TRAP_HOST must match), -api (tests).

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"possessiosec.com/possessio/go/ban"
)

func runTrap(args []string, stdout, stderr io.Writer) int {
	say := func(code int, f string, a ...any) int {
		w := stdout
		if code != 0 {
			w = stderr
		}
		_, _ = fmt.Fprintf(w, "possessio-cfban: trap "+f+"\n", a...)
		return code
	}
	if len(args) < 1 {
		return say(2, "check|apply|status|off|suggest")
	}
	sub := args[0]
	if sub == "suggest" {
		return runTrapSuggest(args[1:], stdout, stderr)
	}
	fl := flag.NewFlagSet("possessio-cfban trap "+sub, flag.ContinueOnError)
	fl.SetOutput(stderr)
	var env, token, apps, api string
	fl.StringVar(&env, "env", ban.TrapEnv, "cloudflare-trap.env")
	fl.StringVar(&token, "token", ban.TrapAuth, "token file (0600)")
	fl.StringVar(&apps, "apps", "", "apps.env: the edge must serve the same decoy name (BK-TRAP05)")
	fl.StringVar(&api, "api", "", "Cloudflare API base (tests only)")
	if err := fl.Parse(args[1:]); err != nil || fl.NArg() != 0 {
		return 2
	}
	switch sub {
	case "check", "apply", "status", "off":
	default:
		return say(2, "check|apply|status|off|suggest")
	}
	raw, err := readSmall(env)
	if err != nil {
		return say(2, "%v", err)
	}
	s, err := ban.ParseTrapEnv(string(raw))
	if err != nil {
		return say(2, "%s: %v", env, err)
	}
	// BK-TRAP05: the record only goes up when the edge already sends the name to the deception zone; otherwise the
	// decoy would reach the default host of the edge.
	if apps != "" && sub != "off" {
		edge, err := edgeTrapHost(apps)
		if err != nil {
			return say(2, "%v", err)
		}
		if edge != s.Host {
			return say(2, "the edge does not serve %s as the decoy (POSSESSIO_EDGE_TRAP_HOST=%q in %s): apply apps.env first", s.Host, edge, apps)
		}
	}
	if sub == "check" {
		return say(0, "check: %s -> %s (proxied)", s.Host, s.Target)
	}
	tok, err := ban.LoadToken(token)
	if err != nil {
		return say(2, "%v", err)
	}
	c, err := ban.NewClient(s.Zone, tok)
	if err != nil {
		return say(2, "%v", err)
	}
	if api != "" {
		if !strings.HasPrefix(api, "https://") && !strings.HasPrefix(api, "http://127.0.0.1:") {
			return say(2, "-api must be https:// (or http://127.0.0.1 in tests)")
		}
		c.API = api
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	switch sub {
	case "apply":
		p, err := c.ApplyTrap(ctx, s)
		if err != nil {
			return say(1, "apply %s: %v", s.Host, err)
		}
		return say(0, "apply %s: %s (record_id=%s)", s.Host, p.Action, p.ID)
	case "status":
		st, err := c.TrapStatus(ctx, s)
		if err != nil {
			return say(1, "status %s: %v", s.Host, err)
		}
		_, _ = fmt.Fprintf(stdout, "%s\t%s\n", s.Host, st)
		if strings.HasPrefix(st, "ready") {
			return 0
		}
		return 1
	default: // off
		n, err := c.RemoveTrap(ctx, s.Host)
		if err != nil {
			return say(1, "off %s: removed %d: %v", s.Host, n, err)
		}
		return say(0, "off %s: %d record(s) removed", s.Host, n)
	}
}

// edgeTrapHost reads POSSESSIO_EDGE_TRAP_HOST from apps.env ("" when absent). Only that line is read; the rest of
// the file is apps.sh's business.
func edgeTrapHost(path string) (string, error) {
	raw, err := readSmall(path)
	if err != nil {
		return "", err
	}
	host := ""
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(strings.TrimRight(sc.Text(), "\r"), "POSSESSIO_EDGE_TRAP_HOST="); ok {
			if host != "" {
				return "", fmt.Errorf("%s: POSSESSIO_EDGE_TRAP_HOST repeated", path)
			}
			host = v
		}
	}
	return host, nil
}
