// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/guard"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/history/vault"
)

const vaultUsage = "usage: possessio-history vault grant|read|export|verify|purge -config F …"

// vaultCLI é o acesso ao cofre do engano (§7): concessões com prazo, leitura e exportação só com concessão vigente,
// tudo na trilha de acesso do cofre antes de qualquer saída (BK-EV04, BK-EV05).
func vaultCLI(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(vaultUsage)
	}
	fs := flag.NewFlagSet("vault "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("config", "", "configuration file")
	to := fs.String("to", "", "grantee")
	by := fs.String("by", "", "granter")
	sess := fs.String("session", "", "deception session id, or * (grant only)")
	hours := fs.Int("hours", 1, "grant duration in hours (at most 8)")
	reason := fs.String("reason", "", "reason")
	grantID := fs.String("grant", "", "grant id")
	reader := fs.String("reader", "", "who reads")
	contracts := fs.String("contracts", "", "guard contract set (intermediate JSON) for patch candidates")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	c, err := loadConfig(*config)
	if err != nil {
		return err
	}
	if c.Vault.Dir == "" || c.Vault.Keyring == "" {
		return errors.New("config: vault.dir and vault.keyring are required")
	}
	key, err := loadSigningKey(c.SigningKey)
	if err != nil {
		return err
	}
	keys := audit.Keys{c.SigningKeyID: key.Key()}
	accessDir := filepath.Join(c.Vault.Dir, "access")
	now := time.Now().UTC()
	switch args[0] {
	case "verify":
		h, recs, err := vault.ReadSession(vault.SessionPath(c.Vault.Dir, *sess))
		if !vault.ValidSession(*sess) || err != nil {
			return errors.New("vault: no such session")
		}
		hdr, err := vault.ParseHeader(h)
		if err != nil {
			return err
		}
		res := vault.VerifyChain(hdr, recs)
		if _, err := fmt.Fprintln(out, res); err != nil {
			return err
		}
		if res != "ok" {
			return errors.New("vault: session does not verify")
		}
		return nil
	case "grant":
		var b [9]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		if *hours < 1 || *hours > 8 {
			return errors.New("vault: -hours must be between 1 and 8")
		}
		g, err := vault.NewGrant("g-"+base64.RawURLEncoding.EncodeToString(b[:]), *to, *by, *sess, history.CleanReason(*reason), now,
			time.Duration(*hours)*time.Hour)
		if err != nil {
			return err
		}
		t, done, err := lockedTrail(accessDir, vault.AccessTrailID, c.SigningKeyID, key)
		if err != nil {
			return err
		}
		defer done()
		if _, err := t.Append("vault.grant", g.Fields()); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "%s valid until %s\n", g.ID, g.Until.Format(time.RFC3339))
		return err
	case "read", "export":
		ring, err := history.LoadKeyring(c.Vault.Keyring)
		if err != nil {
			return err
		}
		lines, err := vault.AccessLines(accessDir, keys)
		if err != nil {
			return err
		}
		g, ok := vault.FindGrant(lines, *grantID)
		if !ok {
			return errors.New("vault: no such grant")
		}
		if r := g.Check(*reader, *sess, now); r != "ok" {
			return errors.New("vault: grant does not allow this read: " + r)
		}
		if !vault.ValidSession(*sess) {
			return errors.New("vault: bad session id")
		}
		var cs *guard.ContractSet
		if *contracts != "" {
			b, err := history.ReadFileAt(*contracts) // -contracts, do operador
			if err != nil {
				return err
			}
			if cs, err = guard.CompileContracts(b); err != nil {
				return err
			}
		}
		h, recs, err := vault.ReadSession(vault.SessionPath(c.Vault.Dir, *sess))
		if err != nil {
			return errors.New("vault: no such session")
		}
		pts, res := vault.Open(h, recs, ring)
		if res != "ok" {
			return errors.New("vault: session does not open: " + res)
		}
		t, done, err := lockedTrail(accessDir, vault.AccessTrailID, c.SigningKeyID, key)
		if err != nil {
			return err
		}
		defer done()
		if _, err := t.Append("vault."+args[0], []audit.Field{{K: "grant", V: g.ID}, {K: "reader", V: *reader}, {K: "session", V: *sess},
			{K: "records", V: len(pts)}}); err != nil {
			return err
		}
		if args[0] == "read" {
			for _, p := range pts {
				if _, err := fmt.Fprintln(out, string(p)); err != nil {
					return err
				}
			}
			return nil
		}
		sum, rs := vault.Summarize(*sess, pts)
		res2 := map[string]any{"summary": sum}
		if cs != nil {
			cands, err := vault.Candidates(*sess, rs, cs, now)
			if err != nil {
				return err
			}
			res2["candidates"] = cands
		}
		b, err := json.MarshalIndent(res2, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, string(b))
		return err
	case "purge":
		days := c.Vault.RetentionDays
		if days == 0 {
			days = vault.DefaultRetentionDays
		}
		if days < 1 || days > vault.MaxRetentionDays {
			return errors.New("config: vault.retention_days must be between 1 and 365")
		}
		t, done, err := lockedTrail(accessDir, vault.AccessTrailID, c.SigningKeyID, key)
		if err != nil {
			return err
		}
		defer done()
		removed, err := vault.Purge(c.Vault.Dir, now, time.Duration(days)*24*time.Hour)
		if len(removed) > 0 {
			if _, aerr := t.Append("vault.purge", []audit.Field{{K: "sessions", V: strings.Join(removed, ",")}, {K: "count", V: len(removed)},
				{K: "retention_days", V: days}}); aerr != nil && err == nil {
				err = aerr
			}
		}
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "removed %d sessions\n", len(removed))
		return err
	}
	return errors.New(vaultUsage)
}
