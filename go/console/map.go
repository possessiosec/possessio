// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"

	"possessiosec.com/possessio/go/console/collectorlog"
)

// The map (BK-CO20): protected applications from the gate configuration and
// the servers with a sensor, with the flows each sensor observed. Nothing is
// drawn that was not read: no flow, no edge.

type mapApp struct {
	ID      string `json:"id"`
	Match   string `json:"match"`
	Origin  string `json:"origin"`
	Backend string `json:"backend"`
}

type mapHost struct {
	Sensor  string              `json:"sensor"`
	Status  string              `json:"status"`
	OS      string              `json:"os"`
	FlowsAt string              `json:"flows_at"`
	Flows   []collectorlog.Flow `json:"flows"`
}

// readGateRoutes reads the routes of possessio-gate.json, read-only.
func readGateRoutes(path string) ([]mapApp, string, error) {
	b, err := os.ReadFile(filepath.Clean(path)) // arquivo do operador, só leitura
	if err != nil {
		return nil, "", err
	}
	var c struct {
		DefaultOrigin string   `json:"defaultOrigin"`
		Routes        []mapApp `json:"routes"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, "", err
	}
	if len(c.Routes) > 512 {
		c.Routes = c.Routes[:512]
	}
	for i := range c.Routes {
		if c.Routes[i].Origin == "" {
			c.Routes[i].Origin = c.DefaultOrigin
		}
	}
	return c.Routes, c.DefaultOrigin, nil
}

func (s *Server) mapView(w http.ResponseWriter, r *http.Request, _ string) {
	out := map[string]interface{}{"gate_config": s.cfg.GateConfig != ""}
	if s.cfg.GateConfig != "" {
		apps, origin, err := readGateRoutes(s.cfg.GateConfig)
		if err != nil {
			out["gate_error"] = "unreadable"
		} else {
			out["apps"], out["default_origin"] = apps, origin
		}
	}
	gate := []string{}
	for _, p := range s.cfg.GateSources {
		gate = append(gate, p.String())
	}
	out["gate_sources"] = gate
	hosts := []mapHost{}
	for _, h := range s.cfg.Store.Snapshot(s.cfg.Now().UTC(), s.cfg.Heartbeat).Hosts {
		mh := mapHost{Sensor: h.Sensor, Status: h.Status, OS: h.OS, Flows: h.Flows}
		if !h.FlowsAt.IsZero() {
			mh.FlowsAt = h.FlowsAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		for i := range mh.Flows {
			if a, err := netip.ParseAddr(mh.Flows[i].Peer); err == nil && s.isGate(a) {
				mh.Flows[i].Peer = "gate:" + mh.Flows[i].Peer
			}
		}
		hosts = append(hosts, mh)
	}
	out["hosts"] = hosts
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) isGate(a netip.Addr) bool {
	for _, p := range s.cfg.GateSources {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}
