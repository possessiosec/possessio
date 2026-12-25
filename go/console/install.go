// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Installation (BK-CO36), read-only: the version, the containers of the suite
// and which optional parts run. The console has no access to Docker; the
// server's support-spool.sh writes the containers' state every 5 minutes and
// the console reads that file. Nothing here starts, stops or installs.

const stateFile = "estado-conteineres.log" // written by support-spool.sh

type containerState struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Image   string `json:"image"`
	Healthy bool   `json:"healthy"` // running, not restarting and not reported unhealthy
}

var stateLine = regexp.MustCompile(`^(\S+) ([A-Za-z0-9][A-Za-z0-9_.-]{0,127}) status="([^"]{0,200})" image=(\S{0,400})$`)

// readContainers returns the containers of the last copy and when it was made; at is zero with nothing to read.
func readContainers(spool string) (list []containerState, at time.Time) {
	list = []containerState{}
	if spool == "" {
		return list, at
	}
	raw, err := readCapped(filepath.Join(spool, stateFile), 1<<20)
	if err != nil {
		return list, at
	}
	for _, l := range strings.Split(string(raw), "\n") {
		m := stateLine.FindStringSubmatch(l)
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
		list = append(list, containerState{Name: m[2], Status: m[3], Image: m[4],
			Healthy: strings.HasPrefix(m[3], "Up") && !strings.Contains(m[3], "unhealthy") && !strings.Contains(m[3], "Paused")})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, at
}

// optionalPart is a part the installer leaves off, found by the name of its container.
type optionalPart struct {
	ID      string `json:"id"`
	On      bool   `json:"on"`
	Command string `json:"command"` // turns it on, on the server
}

const (
	deployDir = "/opt/possessio/current/deploy/"
	// devicesSetup turns device enrollment on; the values are the customer's.
	devicesSetup = "sudo " + deployDir + "container/devices.sh setup --host NAME --issuer URL --audience AUD --jwks URL"
	// spoolStale: two missed copies (support-spool.sh runs every 5 minutes) mean the state is old.
	spoolStale = 15 * time.Minute
)

func (s *Server) installView(w http.ResponseWriter, _ *http.Request, _ string) {
	list, at := readContainers(s.cfg.SupportSpool)
	running := func(component string) bool {
		for _, c := range list {
			for _, part := range strings.FieldsFunc(c.Name, func(r rune) bool { return r == '-' || r == '_' }) {
				if part == component && strings.HasPrefix(c.Status, "Up") {
					return true
				}
			}
		}
		return false
	}
	out := map[string]any{
		"version":    s.cfg.SuiteVersion,
		"containers": list,
		"optional": []optionalPart{
			{"devices", running("enroll"), devicesSetup},
			{"trap", running("trap"), ""},
			{"keycloak", running("keycloak"), ""},
		},
		"check_command":   "sudo " + deployDir + "container/install.sh check",
		"refresh_command": "sudo " + deployDir + "container/support-spool.sh run",
	}
	if !at.IsZero() {
		out["read_at"] = at.UTC().Format(time.RFC3339)
		out["stale"] = s.cfg.Now().Sub(at) > spoolStale
	}
	writeJSON(w, http.StatusOK, out)
}
