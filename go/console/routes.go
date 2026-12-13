// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// gateRoute is a route of possessio-gate.json as the routes screen shows it.
type gateRoute struct {
	ID        string   `json:"id"`
	Match     string   `json:"match"`
	Methods   []string `json:"methods,omitempty"`
	Require   string   `json:"require"`
	StepUp    []string `json:"stepUp,omitempty"`
	Mode      string   `json:"mode"`
	Owner     string   `json:"owner,omitempty"`
	ExpiresAt string   `json:"expiresAt,omitempty"`
	Backend   string   `json:"backend,omitempty"`
}

func readRoutes(path string) ([]gateRoute, error) {
	b, err := os.ReadFile(filepath.Clean(path)) // arquivo do operador, só leitura
	if err != nil {
		return nil, err
	}
	var c struct {
		Routes []gateRoute `json:"routes"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if len(c.Routes) > 512 {
		c.Routes = c.Routes[:512]
	}
	for i := range c.Routes {
		if c.Routes[i].Mode == "" {
			c.Routes[i].Mode = "enforce" // the gate's default (BK-E21)
		}
		if c.Routes[i].Require == "" {
			c.Routes[i].Require = "dpop"
		}
	}
	return c.Routes, nil
}

// traffic is the gate and WAF view (BK-CO22): counts from their logs, routes
// from the gate configuration.
func (s *Server) traffic(w http.ResponseWriter, r *http.Request, _ string) {
	out := map[string]interface{}{"gate_config": s.cfg.GateConfig != ""}
	if s.cfg.Traffic != nil {
		g, wv := s.cfg.Traffic.Snapshot(s.cfg.Now())
		out["gate"], out["waf"] = g, wv
	}
	if s.cfg.GateConfig != "" {
		if rs, err := readRoutes(s.cfg.GateConfig); err == nil {
			out["routes"] = rs
		} else {
			out["gate_error"] = "unreadable"
		}
	}
	out["now"] = s.cfg.Now().UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, out)
}
