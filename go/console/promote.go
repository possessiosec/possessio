// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"net/http"
)

// Promote now (BK-CO35): an operator who does not want to wait for the
// observation window asks for the command that puts one application or the WAF
// in enforce, and gets the way back with it. The console writes nothing on the
// server: the admin runs the command there, which measures again, asks and
// keeps the previous version (apps.sh promote, BK-CD81; waf-promote.sh now,
// BK-WAF68). The way back is undo, which restores the files exactly as they
// were, byte for byte: a partial enforce, or an observation with its owner and
// deadline, comes back as it was, not as a fresh demote.
const (
	promoteAppCommand = "sudo /opt/possessio/current/deploy/container/apps.sh promote "
	demoteAppCommand  = "sudo /opt/possessio/current/deploy/container/apps.sh demote "
	undoAppCommand    = "sudo /opt/possessio/current/deploy/container/apps.sh undo"
	promoteWAFCommand = "sudo /opt/possessio/current/deploy/container/waf-promote.sh now"
	demoteWAFCommand  = "sudo /opt/possessio/current/deploy/container/waf-promote.sh demote"
	undoWAFCommand    = "sudo /opt/possessio/current/deploy/container/waf-promote.sh undo"
	// ownerPlaceholder stands for the admin's e-mail when the application has no owner yet: an observation needs one.
	// The console never writes the operator's e-mail into a command; apps.sh refuses the placeholder as it is.
	ownerPlaceholder = "<seu-e-mail>"
)

// promotePreview prepares the change of one target: an application of
// apps.env, by name, or the WAF.
func (s *Server) promotePreview(w http.ResponseWriter, r *http.Request, op string) {
	var in struct {
		Target string `json:"target"` // app or waf
		Name   string `json:"name"`
		To     string `json:"to"` // enforce or monitor
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if !decode(r, &in) || in.To != "enforce" && in.To != "monitor" {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		s.audit("promote_prepared", op, "refused", "not_admin")
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	out := map[string]any{"to": in.To}
	apply, back := "", ""
	switch in.Target {
	case "waf":
		in.Name = "waf"
		apply = promoteWAFCommand
		if in.To == "monitor" {
			apply = demoteWAFCommand
		}
		back = undoWAFCommand
	case "app":
		apps, err := s.currentApps()
		if err != nil {
			fail(w, http.StatusConflict, "apps_file")
			return
		}
		known, owner := false, ""
		for _, a := range apps {
			if a.Name == in.Name {
				known, owner = true, a.Owner
			}
		}
		if !known { // the name goes into a command: only one that is in apps.env
			fail(w, http.StatusNotFound, "not_found")
			return
		}
		src, _ := s.modesInForce()
		if src == "bundle" { // the signed policy decides the modes: apps.env would change nothing
			fail(w, http.StatusConflict, "bundle")
			return
		}
		apply, back = promoteAppCommand+in.Name, undoAppCommand
		if in.To == "monitor" {
			apply = demoteAppCommand + in.Name
			if owner == "" {
				apply += " --owner '" + ownerPlaceholder + "'"
				out["owner_placeholder"] = ownerPlaceholder
			}
		}
		if s.cfg.Traffic != nil {
			g, _ := s.cfg.Traffic.Snapshot(s.cfg.Now())
			if c := g.Routes[in.Name]; c != nil {
				out["would_refuse"], out["requests"] = c.Monitor, c.Allow+c.Monitor+c.Deny
			}
		}
	default:
		fail(w, http.StatusBadRequest, "target")
		return
	}
	out["command"], out["rollback"] = apply, back
	s.audit("promote_prepared", op, "ok", in.Name+" "+in.To)
	writeJSON(w, http.StatusOK, out)
}
