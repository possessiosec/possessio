// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"net/http"
	"strconv"

	"possessiosec.com/possessio/go/bodylimit"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Parameters (BK-CO44), read-only: in one place, the values chosen for this
// installation, whether each is the default and which screen prepares its
// change. The source is apps.env and, for the token proof, the gate
// configuration; neither has a secret. It is no second way to change them.

type parameter struct {
	ID      string `json:"id"`
	App     string `json:"app,omitempty"` // empty: the whole installation
	Value   string `json:"value"`
	Default bool   `json:"default"`
	Screen  string `json:"screen,omitempty"` // empty: no screen changes it
}

func installationParameters(kv map[string]string) ([]parameter, error) {
	edge, err := edgeFromKV(kv)
	if err != nil {
		return nil, err
	}
	ch, err := challengeFromKV(kv)
	if err != nil {
		return nil, err
	}
	proof, decoy := edge.Proof, edge.TrapHost
	if proof == "" {
		proof = "off"
	}
	if decoy == "" {
		decoy = "none"
	}
	return []parameter{
		{"client_ip", "", edge.Mode, edge.Mode == "direct", "front"},
		{"origin_proof", "", proof, proof == "off", "front"},
		{"decoy_name", "", decoy, decoy == "none", "ban"},
		{"secret_files", "", edge.secretFiles(), edge.SecretFiles == "", "deception"},
		{"challenge_provider", "", ch.Provider, ch.Provider == "native", "setup"},
		{"challenge_when", "", ch.When, ch.When == "under-attack", "setup"},
	}, nil
}

func appParameters(a App) []parameter {
	limit, relay, platform := a.BodyLimit, a.Relay, a.Platform
	if limit == 0 {
		limit = bodylimit.Default
	}
	if relay == "" {
		relay = "observe"
	}
	if platform == "" {
		platform = "generic"
	}
	return []parameter{
		{"mode", a.Name, a.Mode, a.Mode == "enforce", "apps"},
		{"body_limit", a.Name, strconv.Itoa(limit), limit == bodylimit.Default, "apps"},
		{"platform", a.Name, platform, platform == "generic", "apps"},
		{"relay", a.Name, relay, relay == "observe", ""},
	}
}

// proofParameters are the windows of the DPoP proof; absent keys have the gate's defaults.
func proofParameters(path string) ([]parameter, error) {
	raw, err := readCapped(path, 4<<20)
	if err != nil {
		return nil, err
	}
	root, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return nil, err
	}
	block, _ := root["dpop"].(map[string]any)
	var out []parameter
	for _, p := range []struct {
		id, key string
		def     int64
	}{{"proof_age", "maxAgeSeconds", 300}, {"proof_skew", "skewSeconds", 60}} {
		v, ok := block[p.key].(int64)
		if !ok {
			v = p.def
		}
		out = append(out, parameter{p.id, "", strconv.FormatInt(v, 10), v == p.def, ""})
	}
	return out, nil
}

func (s *Server) parametersView(w http.ResponseWriter, _ *http.Request, _ string) {
	list := []parameter{}
	unreadable := []string{}
	if s.cfg.AppsFile != "" {
		if rows, err := readAppsParameters(s.cfg.AppsFile); err != nil {
			unreadable = append(unreadable, "apps.env")
		} else {
			list = append(list, rows...)
		}
	}
	if s.cfg.GateConfig != "" {
		if rows, err := proofParameters(s.cfg.GateConfig); err != nil {
			unreadable = append(unreadable, "possessio-gate.json")
		} else {
			list = append(list, rows...)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": s.cfg.AppsFile != "" || s.cfg.GateConfig != "", "parameters": list, "unreadable": unreadable})
}

func readAppsParameters(path string) ([]parameter, error) {
	raw, err := readCapped(path, appsFileMax)
	if err != nil {
		return nil, err
	}
	kv, err := readAppsKV(string(raw))
	if err != nil {
		return nil, err
	}
	out, err := installationParameters(kv)
	if err != nil {
		return nil, err
	}
	apps, err := parseApps(string(raw))
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		out = append(out, appParameters(a)...)
	}
	return out, nil
}
