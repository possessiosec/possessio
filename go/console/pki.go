// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// PKI (BK-CO37), read-only: until when each certificate of the installation is
// valid and how a device loses access. The server's support-spool.sh writes
// name and expiry (certs.sh list), never a path nor a key; the console renews
// nothing and issues nothing.

const certsFile = "certificados.log"

// Certificates between the services renew themselves with 30 days left; 25 or less means the renewal did not run
// (the same margin of certs.sh check). The public one is the operator's: warned 30 days before.
const (
	serviceWarnDays = 25
	publicWarnDays  = 30
)

type certView struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"` // ca, service or public
	NotAfter   string `json:"not_after,omitempty"`
	Days       int    `json:"days"`
	State      string `json:"state"` // ok, soon, expired, unreadable
	SelfSigned bool   `json:"self_signed"`
}

var certLine = regexp.MustCompile(`^(\S+) certificate name=([a-z][a-z-]{0,40}) kind=(ca|service|public) (?:unreadable|self_signed=(yes|no) not_after="([^"]{1,40})")$`)

// readCerts returns the certificates of the last copy and when it was made; at is zero with nothing to read.
func readCerts(spool string, now time.Time) (list []certView, at time.Time) {
	list = []certView{}
	if spool == "" {
		return list, at
	}
	raw, err := readCapped(filepath.Join(spool, certsFile), 1<<20)
	if err != nil {
		return list, at
	}
	for _, l := range strings.Split(string(raw), "\n") {
		m := certLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		t, err := time.Parse(time.RFC3339, m[1])
		if err != nil {
			continue
		}
		if t.After(at) {
			at = t
		}
		c := certView{Name: m[2], Kind: m[3], State: "unreadable", SelfSigned: m[4] == "yes"}
		if end, err := time.Parse("Jan _2 15:04:05 2006 MST", m[5]); err == nil {
			warn := map[string]int{"ca": caWarnDays, "service": serviceWarnDays, "public": publicWarnDays}[c.Kind]
			c.NotAfter, c.Days, c.State = end.UTC().Format(time.RFC3339), int(end.Sub(now)/(24*time.Hour)), "ok"
			switch {
			case !end.After(now):
				c.Days, c.State = 0, "expired"
			case c.Days <= warn:
				c.State = "soon"
			}
		}
		list = append(list, c)
	}
	return list, at
}

func (s *Server) pkiView(w http.ResponseWriter, _ *http.Request, _ string) {
	list, at := readCerts(s.cfg.SupportSpool, s.cfg.Now())
	out := map[string]any{
		"certificates":    list,
		"device_ca":       false,
		"check_command":   "sudo " + deployDir + "container/certs.sh check",
		"renew_command":   "sudo " + deployDir + "container/certs.sh renew",
		"rotate_command":  "sudo " + deployDir + "container/certs.sh rotate-ca --yes",
		"devices_command": devicesSetup,
		"refresh_command": "sudo " + deployDir + "container/support-spool.sh run",
	}
	for _, c := range list {
		if c.Name == "devices-ca" {
			out["device_ca"] = true
		}
	}
	if !at.IsZero() {
		out["read_at"] = at.UTC().Format(time.RFC3339)
		out["stale"] = s.cfg.Now().Sub(at) > spoolStale
	}
	writeJSON(w, http.StatusOK, out)
}
