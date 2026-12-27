// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-cfban is the fail2ban action of S-0052: it turns a ban into an IP Access rule of the Cloudflare
// zone or, with POSSESSIO_BAN_CF_SCOPE=hosts, into a custom rule limited to the protected host names (BK-BAN33),
// removes it on unban, reconciles what fail2ban and Cloudflare say, and renders the fail2ban files from
// ban.env. The token is read from a 0600 file on the server; it never goes on a command line or into a log.
//
//	possessio-cfban check  ban.env              check the file
//	possessio-cfban render ban.env DIR          write the fail2ban and nginx files under DIR (DIR/etc/...)
//	possessio-cfban jails  ban.env              jails that carry the Cloudflare action, one per line
//	possessio-cfban ban    --jail J IP          block IP in the zone or on its host names (fail2ban actionban)
//	possessio-cfban unban  --jail J IP          remove the rules of J for IP (fail2ban actionunban)
//	possessio-cfban sync   --jail J             banned addresses on stdin; remove orphans, add missing
//	possessio-cfban purge  [--jail J]           remove every rule of the integration (or of one jail)
//	possessio-cfban list   [--jail J]           list the rules of the integration
//	possessio-cfban verify                      token active and able to read the zone's rules
//	possessio-cfban ranges update|show [-provider cloudflare]   the provider's official address list, kept updated
//	possessio-cfban origin check|status|prepare|enable|prune|off   proof that a connection is our Cloudflare zone
//	                                            (Authenticated Origin Pulls; see origin.go)
//
// Common flags: -env (default /etc/possessio/ban.env), -token (default /etc/possessio/secrets/cloudflare.token),
// -lock (hosts scope: the lock that serialises changes of the custom rules; default /run/possessio-cfban.lock, in a
// directory only root writes).
// Exit: 0 ok, 1 failure (fail2ban logs it), 2 usage or invalid configuration.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/ban"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, time.Now))
}

type opts struct {
	env, token, api, jail, ranges, lock string
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, now func() time.Time) int {
	if len(args) < 1 {
		usage(stderr)
		return 2
	}
	cmd := args[0]
	if cmd == "origin" {
		return runOrigin(args[1:], stdout, stderr, now)
	}
	if cmd == "trap" {
		return runTrap(args[1:], stdout, stderr)
	}
	if cmd == "ranges" {
		return runRanges(args[1:], stdout, stderr, now)
	}
	fs := flag.NewFlagSet("possessio-cfban "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o opts
	fs.StringVar(&o.env, "env", ban.EnvPath, "ban.env")
	fs.StringVar(&o.token, "token", ban.AuthFile, "token file (0600, owned by the user running this)")
	fs.StringVar(&o.api, "api", "", "Cloudflare API base (tests only: https://, or http://127.0.0.1)")
	fs.StringVar(&o.jail, "jail", "", "fail2ban jail")
	fs.StringVar(&o.ranges, "ranges", ban.RangesPath("cloudflare"), "updated Cloudflare list (embedded list when missing)")
	fs.StringVar(&o.lock, "lock", defaultLockPath(), "lock file of the hosts scope")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	// BK-BAN25: the list updated on the server, when there is one, is what is trusted and never banned.
	if ps, err := ban.LoadRanges(ban.Providers["cloudflare"], o.ranges); err != nil {
		_, _ = fmt.Fprintf(stderr, "possessio-cfban: %s: %v\n", o.ranges, err)
		return 2
	} else {
		ban.UseCloudflareRanges(ps) // nil: the embedded list
	}
	rest := fs.Args()
	say := func(code int, f string, a ...any) int {
		w := stdout
		if code != 0 {
			w = stderr
		}
		_, _ = fmt.Fprintf(w, "possessio-cfban: "+f+"\n", a...)
		return code
	}
	switch cmd {
	case "check":
		if len(rest) != 1 {
			return say(2, "check ban.env")
		}
		s, err := readEnv(rest[0])
		if err != nil {
			return say(2, "%v", err)
		}
		if n := s.ScopeNote(); n != "" {
			_, _ = fmt.Fprintf(stderr, "possessio-cfban: %s\n", n)
		}
		return say(0, "ok: edge=%t nginx=%t jails=%d cloudflare=%t", s.Edge, s.Nginx, len(s.Jails), s.Cloudflare)
	case "jails":
		// The jails that carry the Cloudflare action, one per line (ban.sh restarts and checks each).
		if len(rest) != 1 {
			return say(2, "jails ban.env")
		}
		s, err := readEnv(rest[0])
		if err != nil {
			return say(2, "%v", err)
		}
		for _, j := range s.CloudflareJails() {
			_, _ = fmt.Fprintln(stdout, j)
		}
		return 0
	case "render":
		if len(rest) != 2 {
			return say(2, "render ban.env DIR")
		}
		s, err := readEnv(rest[0])
		if err != nil {
			return say(2, "%v", err)
		}
		// Staging directory of ban.sh, which installs each file with its own mode. Written through os.Root: no
		// name leaves the directory nor follows a link out of it.
		root, err := os.OpenRoot(filepath.Clean(rest[1]))
		if err != nil {
			return say(1, "staging directory %s: missing", rest[1])
		}
		defer func() { _ = root.Close() }()
		for _, f := range s.Files() {
			name := strings.TrimPrefix(f.Path, "/")
			if err := root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
				return say(1, "mkdir %s", filepath.Dir(name))
			}
			if err := root.WriteFile(name, []byte(f.Content), 0o600); err != nil {
				return say(1, "write %s", name)
			}
		}
		return 0
	}

	s, err := readEnv(o.env)
	if err != nil {
		return say(2, "%v", err)
	}
	if !s.Cloudflare {
		return say(2, "cloudflare is off in %s", o.env)
	}
	if o.jail != "" && !validJail(o.jail) {
		return say(2, "invalid jail name")
	}
	tok, err := ban.LoadToken(o.token)
	if err != nil {
		return say(2, "%v", err)
	}
	c, err := ban.NewClient(s.Zone, tok)
	if err != nil {
		return say(2, "%v", err)
	}
	if o.api != "" {
		if !strings.HasPrefix(o.api, "https://") && !strings.HasPrefix(o.api, "http://127.0.0.1:") {
			return say(2, "-api must be https:// (or http://127.0.0.1 in tests)")
		}
		c.API = o.api
	}
	c.Spared = s.Spared()
	hosts := s.Cloudflare && s.Scope == ban.ScopeHosts
	var lockErr error // a ban that could not get the lock: on the whole zone (BK-BAN36)
	if hosts {
		c.Hosts = s.CFHosts
		switch cmd {
		case "ban", "unban", "sync", "purge":
			unlock, err := lockFile(o.lock)
			switch {
			case err == nil:
				defer unlock()
			case cmd == "ban" && errors.Is(err, errLockBusy):
				// Changing a custom rule without the lock could drop another run's address; an IP Access rule is one
				// address and needs no lock. The ban holds, wider, and the next sync moves it back.
				lockErr, c.Hosts = err, nil
			default:
				return say(1, "%v", err)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()

	switch cmd {
	case "ban", "unban":
		if o.jail == "" || len(rest) != 1 {
			return say(2, "%s --jail J IP", cmd)
		}
		a, err := ban.Target(rest[0], s.Spared())
		if errors.Is(err, ban.ErrSpared) {
			// ignoreip should have stopped it; never block a spared address, and say so in fail2ban's log.
			return say(0, "%s %s skipped: address is never banned at Cloudflare", cmd, rest[0])
		}
		if err != nil {
			return say(2, "%v", err)
		}
		if cmd == "ban" {
			mode := s.ModeFor(o.jail)
			err := c.Ban(ctx, a, mode, o.jail)
			if err == nil && lockErr != nil {
				err = fmt.Errorf("%w (%v)", ban.ErrZoneFallback, lockErr)
			}
			if errors.Is(err, ban.ErrZoneFallback) {
				// BK-BAN36: blocked, but on every host name of the zone; the line, with the reason, goes to fail2ban's
				// log and sync moves the address back to the custom rule once there is room.
				_, _ = fmt.Fprintf(stderr, "possessio-cfban: warning: ban %s (%s): %s on the whole zone: %v\n", a, o.jail, mode, err)
				return say(0, "ban %s (%s): %s at Cloudflare, whole zone (fallback)", a, o.jail, mode)
			}
			if err != nil {
				return say(1, "ban %s (%s) failed: %v", a, o.jail, err)
			}
			if hosts {
				return say(0, "ban %s (%s): %s at Cloudflare on %d host name(s)", a, o.jail, mode, len(c.Hosts))
			}
			return say(0, "ban %s (%s): %s at Cloudflare", a, o.jail, mode)
		}
		n, err := c.Unban(ctx, a, o.jail)
		if err != nil {
			return say(1, "unban %s (%s) failed after %d rule(s): %v", a, o.jail, n, err)
		}
		return say(0, "unban %s (%s): %d rule(s) removed", a, o.jail, n)
	case "sync":
		if o.jail == "" {
			return say(2, "sync --jail J (banned addresses on stdin)")
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, 4<<20))
		if err != nil {
			return say(1, "stdin unreadable")
		}
		var banned []netip.Addr
		for _, f := range strings.Fields(string(raw)) {
			a, err := ban.Target(f, s.Spared())
			if err != nil {
				continue // spared or not an address: never at Cloudflare
			}
			banned = append(banned, a)
		}
		rep, err := c.Sync(ctx, o.jail, s.ModeFor(o.jail), banned, now())
		if err != nil {
			return say(1, "sync %s failed: %v (kept %d, removed %d, added %d)", o.jail, err, rep.Kept, rep.Removed, rep.Added)
		}
		if rep.Zone > 0 {
			_, _ = fmt.Fprintf(stderr, "possessio-cfban: warning: sync %s: %d address(es) still banned on the whole zone: %s\n", o.jail, rep.Zone, rep.Why)
		}
		return say(0, "sync %s: kept %d, removed %d, added %d, too recent %d, whole zone %d", o.jail, rep.Kept, rep.Removed, rep.Added, rep.Young, rep.Zone)
	case "purge":
		rules, err := c.Rules(ctx, nil, o.jail)
		if err != nil {
			return say(1, "purge: %v", err)
		}
		for i, r := range rules {
			if err := c.Delete(ctx, r.ID); err != nil {
				return say(1, "purge: removed %d of %d: %v", i, len(rules), err)
			}
		}
		n := 0
		if hosts {
			if n, err = c.PurgeScoped(ctx, o.jail); err != nil {
				return say(1, "purge: %d IP Access rule(s) removed, then custom rules failed after %d: %v", len(rules), n, err)
			}
		}
		return say(0, "purge: %d rule(s) removed", len(rules)+n)
	case "list":
		rules, err := c.Rules(ctx, nil, o.jail)
		if err != nil {
			return say(1, "list: %v", err)
		}
		for _, r := range rules {
			_, _ = fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", r.Value, r.Mode, r.Notes, r.Created.UTC().Format(time.RFC3339))
		}
		if hosts {
			// One line per address of the custom rules, same columns, the last one the rule's last change; a rule
			// edited by hand (not in the integration's form) is listed as such.
			scoped, err := c.ScopedRules(ctx, o.jail)
			if err != nil {
				return say(1, "list: %v", err)
			}
			for _, r := range scoped {
				when := r.Updated.UTC().Format(time.RFC3339)
				if !r.Readable {
					_, _ = fmt.Fprintf(stdout, "(edited by hand)\t%s\t%s\t%s\n", r.Mode, ban.Note(r.Jail), when)
					continue
				}
				for _, p := range r.Prefixes {
					v := p.String()
					if p.IsSingleIP() {
						v = p.Addr().String()
					}
					_, _ = fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", v, r.Mode, ban.Note(r.Jail), when)
				}
			}
		}
		return 0
	case "verify":
		if n := s.ScopeNote(); n != "" {
			_, _ = fmt.Fprintf(stderr, "possessio-cfban: %s\n", n)
		}
		if err := c.Verify(ctx); err != nil {
			return say(1, "verify: %v", err)
		}
		if hosts {
			return say(0, "verify: token active, zone rules and custom rules readable")
		}
		return say(0, "verify: token active, zone rules readable")
	}
	usage(stderr)
	return 2
}

func validJail(j string) bool {
	if len(j) < 1 || len(j) > 32 || j[0] < 'a' || j[0] > 'z' {
		return false
	}
	for _, r := range j {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// readEnv reads ban.env through os.Root on its directory, at most 64 KiB.
func readEnv(path string) (ban.Settings, error) {
	raw, err := readSmall(path)
	if err != nil {
		return ban.Settings{}, err
	}
	return ban.ParseEnv(string(raw))
}

// smallFileMax caps a settings file: apps.env with 128 applications and every optional key fits (BK-CD92).
const smallFileMax = 256 << 10

// readSmall reads a settings file through os.Root on its directory, at most smallFileMax bytes.
func readSmall(path string) ([]byte, error) {
	path = filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("%s: missing", path)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("%s: missing", path)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, smallFileMax+1))
	if err != nil {
		return nil, fmt.Errorf("%s: unreadable", path)
	}
	if len(raw) > smallFileMax {
		return nil, fmt.Errorf("%s: too large", path)
	}
	return raw, nil
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: possessio-cfban check|render|jails|ban|unban|sync|purge|list|verify|ranges|origin|trap (see the package comment)")
}
