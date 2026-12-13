// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Protections (BK-CO23): the console shows the policy in force (the bundle
// the gate applied, -sync-bundle, or else the gate configuration as version 0),
// lets an operator edit route modes and requirements, previews which changes
// loosen with the control plane's own rules (cpsync.PolicyChanges) and hands
// the policy file and the `possessio sync sign` command to the operator, who
// signs it with their own key. The console never signs nor publishes a bundle.

func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) // arquivo do operador, só leitura
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, max))
}

// currentPolicy returns the policy in force and the cpsync state to compare with.
func (s *Server) currentPolicy() (string, int64, map[string]any, *cpsync.State, error) {
	if s.cfg.SyncBundle != "" {
		raw, err := readCapped(s.cfg.SyncBundle, 4<<20)
		if err == nil {
			env, err := jsonstrict.ParseObject(string(raw))
			if err == nil {
				p, _ := env["payload"].(string)
				pb, err := base64.RawURLEncoding.DecodeString(p)
				if err == nil {
					payload, err := jsonstrict.ParseObject(string(pb))
					if err == nil {
						pol, _ := payload["policy"].(map[string]any)
						v, _ := payload["version"].(int64)
						st, err := cpsync.StateFromJSON(map[string]any{"version": v, "digest": "", "policy": pol})
						if err == nil {
							return "bundle", v, pol, st, nil
						}
					}
				}
			}
		}
	}
	if s.cfg.GateConfig != "" {
		raw, err := readCapped(s.cfg.GateConfig, 4<<20)
		if err != nil {
			return "", 0, nil, nil, err
		}
		st, err := cpsync.BaselineFromGateConfig(string(raw))
		if err != nil {
			return "", 0, nil, nil, err
		}
		root, err := jsonstrict.ParseObject(string(raw))
		if err != nil {
			return "", 0, nil, nil, err
		}
		routes, _ := root["routes"].([]any)
		if routes == nil {
			routes = []any{}
		}
		return "gate-config", 0, map[string]any{"antiDowngrade": true, "routes": routes}, st, nil
	}
	return "", 0, nil, nil, os.ErrNotExist
}

func (s *Server) policyView(w http.ResponseWriter, r *http.Request, _ string) {
	src, v, pol, _, err := s.currentPolicy()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"configured": s.cfg.SyncBundle != "" || s.cfg.GateConfig != "", "error": "unreadable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"configured": true, "source": src, "version": v, "policy": pol})
}

func (s *Server) policyPreview(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	in, err := jsonstrict.ParseObject(string(body))
	pol, ok := in["policy"].(map[string]any)
	if err != nil || !ok {
		fail(w, http.StatusBadRequest, "policy")
		return
	}
	_, _, _, st, err := s.currentPolicy()
	if err != nil {
		fail(w, http.StatusConflict, "not_configured")
		return
	}
	loosened, err := cpsync.PolicyChanges(st, pol)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "invalid_policy"})
		return
	}
	text, _ := json.MarshalIndent(pol, "", "  ")
	s.audit("policy_prepared", op, "ok", "")
	writeJSON(w, http.StatusOK, map[string]interface{}{"loosened": loosened, "second_signature": len(loosened) > 0, "policy_text": string(text)})
}
