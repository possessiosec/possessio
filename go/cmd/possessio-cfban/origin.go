// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

// possessio-cfban origin: per-hostname Authenticated Origin Pulls (stage 3 of spec/suite/cloudflare.md).
//
//	origin check   cloudflare.env and the trust file are valid
//	origin status  one line per name; exit 0 when every name is active on a certificate the edge trusts
//	origin prepare create and upload a certificate when needed (or -force), add its CA to the trust file;
//	               prints "new cert_id=ID" or "nothing to do"
//	origin enable  -cert-id ID: bind every name to ID (must be in the trust file)
//	origin prune   remove our unused certificates and their CAs once every name is active on one certificate
//	origin off     drop every name's binding and remove our certificates (stop requiring the certificate first)
//
// Flags: -env (/etc/possessio/cloudflare.env), -token (/etc/possessio/secrets/cloudflare-origin.token),
// -trust (/etc/possessio/pki/envoy/cloudflare-origin-ca.crt), -api (tests).

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/ban"
)

func runOrigin(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	say := func(code int, f string, a ...any) int {
		w := stdout
		if code != 0 {
			w = stderr
		}
		_, _ = fmt.Fprintf(w, "possessio-cfban: origin "+f+"\n", a...)
		return code
	}
	if len(args) < 1 {
		return say(2, "check|status|prepare|enable|prune|off")
	}
	sub := args[0]
	fl := flag.NewFlagSet("possessio-cfban origin "+sub, flag.ContinueOnError)
	fl.SetOutput(stderr)
	var env, token, trustPath, api, certID string
	var force bool
	fl.StringVar(&env, "env", ban.CloudflareEnv, "cloudflare.env")
	fl.StringVar(&token, "token", ban.OriginAuthFile, "token file (0600)")
	fl.StringVar(&trustPath, "trust", ban.OriginTrustPath, "the edge's trust file for Cloudflare's certificate")
	fl.StringVar(&api, "api", "", "Cloudflare API base (tests only)")
	fl.StringVar(&certID, "cert-id", "", "certificate to enable")
	fl.BoolVar(&force, "force", false, "prepare a new certificate even if the current one is fine")
	if err := fl.Parse(args[1:]); err != nil || fl.NArg() != 0 {
		return 2
	}
	raw, err := readSmall(env)
	if err != nil {
		return say(2, "%v", err)
	}
	s, err := ban.ParseCFEnv(string(raw))
	if err != nil {
		return say(2, "%s: %v", env, err)
	}
	trust, err := readTrust(trustPath)
	if err != nil {
		return say(2, "%v", err)
	}
	if sub == "check" {
		return say(0, "check: %d name(s), %d CA(s) in the trust file", len(s.Hosts), len(trust))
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
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()

	switch sub {
	case "status":
		st, err := c.ReadOrigin(ctx, s, trust, now())
		if err != nil {
			return say(1, "status: %v", err)
		}
		for _, h := range st.Hosts {
			exp := "-"
			if !h.ExpiresOn.IsZero() {
				exp = h.ExpiresOn.UTC().Format(time.RFC3339)
			}
			_, _ = fmt.Fprintf(stdout, "%s\tenabled=%t\tstatus=%s\tcert_status=%s\tcert_id=%s\texpires=%s\n",
				h.Hostname, h.Enabled, dash(h.Status), dash(h.CertStatus), dash(h.CertID), exp)
		}
		switch {
		case st.Ready:
			return say(0, "status: ready (cert_id=%s)", st.Current)
		case st.Renew:
			return say(1, "status: a new certificate is needed (run apply)")
		default:
			return say(1, "status: Cloudflare is still switching; check again in a few minutes")
		}
	case "prepare":
		st, err := c.ReadOrigin(ctx, s, trust, now())
		if err != nil {
			return say(1, "prepare: %v", err)
		}
		if !st.Renew && !force {
			return say(0, "prepare: nothing to do (cert_id=%s)", st.Current)
		}
		id, next, err := c.PrepareOrigin(ctx, trust, now())
		if err != nil {
			return say(1, "prepare: %v", err)
		}
		if err := writeTrust(trustPath, next); err != nil {
			return say(1, "prepare: certificate %s uploaded but the trust file was not written: %v", id, err)
		}
		return say(0, "prepare: new cert_id=%s", id)
	case "enable":
		if err := c.EnableOrigin(ctx, s, certID, trust); err != nil {
			return say(1, "enable: %v", err)
		}
		return say(0, "enable: %d name(s) on cert_id=%s", len(s.Hosts), certID)
	case "prune":
		rep, err := c.PruneOrigin(ctx, s, trust, now())
		if err != nil {
			return say(1, "prune: %v", err)
		}
		if len(rep.Kept) != len(trust) {
			if err := writeTrust(trustPath, rep.Kept); err != nil {
				return say(1, "prune: %v", err)
			}
		}
		return say(0, "prune: %d certificate(s) removed, %d CA(s) kept", len(rep.Deleted), len(rep.Kept))
	case "off":
		n, err := c.DisableOrigin(ctx, s)
		if err != nil {
			return say(1, "off: %v", err)
		}
		return say(0, "off: names released, %d certificate(s) removed", n)
	}
	return say(2, "check|status|prepare|enable|prune|off")
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// readTrust reads the trust file; a missing file is an empty list.
func readTrust(path string) ([]ban.TrustEntry, error) {
	raw, err := readSmall(path)
	if err != nil {
		if _, serr := os.Stat(filepath.Clean(path)); errors.Is(serr, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return ban.ParseTrust(string(raw))
}

// writeTrust replaces the trust file atomically. It holds CA certificates only, which are public: 0644, so the
// edge (uid 65532) can read it.
func writeTrust(path string, es []ban.TrustEntry) error {
	return writeAtomic(path, ban.RenderTrust(es))
}
