// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Devices (BK-CO38), read-only: how many devices the registry has in each
// state and its last changes. The console has no access to the database; the
// server's support-spool.sh writes the counts and the random device ids, never
// the user, a key or a certificate. The console neither enrolls nor
// revokes: it shows the command to run on the server (BK-CO47).

const devicesFile = "aparelhos.log"

type deviceState struct {
	State string `json:"state"`
	Count int    `json:"count"`
	New7d int    `json:"new_7d"`
}

type deviceEvent struct {
	At     string `json:"at"`
	Action string `json:"action"`
	Device string `json:"device"`
}

var (
	deviceStateLine = regexp.MustCompile(`^(\S+) devices state=(active|suspended|revoked|pending_attestation) count=(\d{1,9}) new_7d=(\d{1,9})$`)
	deviceEventLine = regexp.MustCompile(`^\S+ device_event at=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) action=([a-z_]{1,40}) device=([A-Za-z0-9_-]{1,64})$`)
	deviceReadLine  = regexp.MustCompile(`^(\S+) registry read$`)
)

func (s *Server) enrolledView(w http.ResponseWriter, _ *http.Request, _ string) {
	containers, stateAt := readContainers(s.cfg.SupportSpool)
	out := map[string]any{"setup_command": devicesSetup, "refresh_command": "sudo " + deployDir + "container/support-spool.sh run",
		"status_command": "sudo " + deployDir + "container/devices.sh status",
		"device_command": "sudo " + deployDir + "container/devices.sh"}
	on := false
	for _, c := range containers {
		on = on || (strings.Contains(c.Name, "enroll") && strings.HasPrefix(c.Status, "Up"))
	}
	states, events := []deviceState{}, []deviceEvent{}
	var at time.Time
	if on {
		if raw, err := readCapped(filepath.Join(s.cfg.SupportSpool, devicesFile), 1<<20); err == nil {
			for _, l := range strings.Split(string(raw), "\n") {
				if m := deviceReadLine.FindStringSubmatch(l); m != nil {
					at, _ = time.Parse(time.RFC3339, m[1])
				} else if m := deviceStateLine.FindStringSubmatch(l); m != nil {
					n, _ := strconv.Atoi(m[3])
					k, _ := strconv.Atoi(m[4])
					states = append(states, deviceState{m[2], n, k})
				} else if m := deviceEventLine.FindStringSubmatch(l); m != nil {
					events = append(events, deviceEvent{m[1], m[2], m[3]})
				}
			}
		}
	}
	switch {
	case stateAt.IsZero():
		out["enrollment"] = "unknown"
	case on:
		out["enrollment"] = "on"
	default:
		out["enrollment"] = "off"
	}
	out["states"], out["events"] = states, events
	if !at.IsZero() {
		out["read_at"] = at.UTC().Format(time.RFC3339)
		out["stale"] = s.cfg.Now().Sub(at) > spoolStale
	}
	writeJSON(w, http.StatusOK, out)
}
