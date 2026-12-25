// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"net/http"
	"strings"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/l7"
)

// Anti-robot challenge (BK-CO43), read-only: the configuration the gate runs
// with, read by the gate's own parser so that defaults are the real ones,
// whether it acts now (posture layer) and what the decision log says of it.
// Changing it stays in the assistant and in apps.env (BK-CO32). The provider
// secret is in neither file and never reaches the console.

type challengeSettings struct {
	Provider        string `json:"provider"`
	When            string `json:"when"`
	Hostname        string `json:"hostname,omitempty"`
	PassSeconds     int    `json:"pass_seconds"`
	AttackPass      int    `json:"attack_pass_seconds"`
	Bits            int    `json:"bits"`
	AttackBits      int    `json:"attack_bits"`
	Score           string `json:"score"` // monitor or enforce
	HostnameMissing bool   `json:"hostname_missing"`
}

func readChallenge(path string) (*challengeSettings, error) {
	raw, err := readCapped(path, 4<<20)
	if err != nil {
		return nil, err
	}
	root, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return nil, err
	}
	block, ok := root["challenge"].(map[string]any)
	if root["challenge"] != nil && !ok {
		return nil, challenge.ErrConfig
	}
	c, err := challenge.ParseConfig(block)
	if err != nil {
		return nil, err
	}
	return &challengeSettings{Provider: c.Provider, When: c.When, Hostname: c.Hostname, PassSeconds: int(c.PassTTL.Seconds()),
		AttackPass: int(c.UnderAttackPassTTL.Seconds()), Bits: c.DifficultyBits, AttackBits: c.UnderAttackBits, Score: c.Score.Mode,
		HostnameMissing: c.Provider != "native" && c.Hostname == ""}, nil
}

func (s *Server) challengeView(w http.ResponseWriter, _ *http.Request, _ string) {
	out := map[string]any{"configured": s.cfg.GateConfig != "", "acting": "unknown", "log": s.cfg.Traffic != nil}
	if s.cfg.GateConfig != "" {
		c, err := readChallenge(s.cfg.GateConfig)
		if err != nil {
			out["error"] = "unreadable"
		} else {
			out["settings"] = c
			posture := ""
			if s.cfg.PostureRoot != "" {
				posture = readPostureLayer(s.cfg.PostureRoot)[l7.ParanoiaKey]
			}
			switch {
			case c.When == "always" || posture == "100":
				out["acting"] = "yes"
			case posture == "0":
				out["acting"] = "no"
			}
		}
	}
	if s.cfg.Traffic != nil {
		g, _ := s.cfg.Traffic.Snapshot(s.cfg.Now())
		reasons := map[string]int{}
		for k, n := range g.Reasons {
			if name, ok := strings.CutPrefix(k, "challenge."); ok {
				reasons[name] = n
			}
		}
		out["reasons"] = reasons
	}
	writeJSON(w, http.StatusOK, out)
}
