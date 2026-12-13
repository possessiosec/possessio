// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/ops"
)

// opsStale: a status older than this means possessio-ops stopped; the
// screens say so instead of showing old numbers as current (BK-OP40).
const opsStale = 5 * time.Minute

const maxOpsStatus = 4 << 20

func readOpsStatus(path string) (ops.Status, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return ops.Status{}, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxOpsStatus+1))
	if err != nil {
		return ops.Status{}, err
	}
	if len(b) > maxOpsStatus {
		return ops.Status{}, errors.New("ops status too large")
	}
	if _, err := jsonstrict.ParseObject(string(b)); err != nil {
		return ops.Status{}, errors.New("ops status is not strict JSON")
	}
	var st ops.Status
	if err := json.Unmarshal(b, &st); err != nil {
		return ops.Status{}, err
	}
	return st, nil
}

// opsView serves the possessio-ops status read-only: the start page
// (health, latency, versions, alarms), storage per kind with the oldest
// record still present, and the update screen (BK-OP40..OP43).
func (s *Server) opsView(w http.ResponseWriter, r *http.Request, _ string) {
	now := s.cfg.Now().UTC()
	out := map[string]interface{}{"configured": s.cfg.OpsStatus != "", "now": now.Format(time.RFC3339)}
	if s.cfg.OpsStatus != "" {
		st, err := readOpsStatus(s.cfg.OpsStatus)
		switch {
		case errors.Is(err, os.ErrNotExist):
			out["error"] = "missing"
		case err != nil:
			out["error"] = "unreadable"
		default:
			out["status"] = st
			out["stale"] = now.Sub(st.At) > opsStale
		}
	}
	writeJSON(w, http.StatusOK, out)
}
