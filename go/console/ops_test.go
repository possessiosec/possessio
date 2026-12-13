// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/ops"
)

// BK-OP40: the start page reads possessio-ops' status read-only, says when it
// is missing or stale, and needs a session.
func TestOpsStatus(t *testing.T) {
	r := newRig(t, "")
	if res := r.do("GET", "/api/ops", nil, nil, nil); res.code != 401 {
		t.Fatalf("sem sessão: %d", res.code)
	}
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	if res := r.do("GET", "/api/ops", nil, c, nil); !strings.Contains(string(res.body), `"configured":false`) {
		t.Fatalf("%s", res.body)
	}
	path := filepath.Join(t.TempDir(), ops.StatusFile)
	r.srv.cfg.OpsStatus = path
	if res := r.do("GET", "/api/ops", nil, c, nil); !strings.Contains(string(res.body), `"error":"missing"`) {
		t.Fatalf("%s", res.body)
	}
	now := r.srv.cfg.Now().UTC()
	st := ops.Status{At: now.Add(-time.Minute), Host: "prot-01", Health: "warn", Latency: ops.Latency{P99: 120 * time.Millisecond}}
	b, _ := json.Marshal(st)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Stale  bool       `json:"stale"`
		Status ops.Status `json:"status"`
	}
	res := r.do("GET", "/api/ops", nil, c, nil)
	if err := json.Unmarshal(res.body, &out); err != nil || out.Stale || out.Status.Host != "prot-01" || out.Status.Latency.P99 != 120*time.Millisecond {
		t.Fatalf("%v %s", err, res.body)
	}
	st.At = now.Add(-time.Hour)
	b, _ = json.Marshal(st)
	_ = os.WriteFile(path, b, 0o600)
	res = r.do("GET", "/api/ops", nil, c, nil)
	if err := json.Unmarshal(res.body, &out); err != nil || !out.Stale {
		t.Fatalf("status velho não marcado: %s", res.body)
	}
	_ = os.WriteFile(path, []byte("{x"), 0o600)
	if res := r.do("GET", "/api/ops", nil, c, nil); !strings.Contains(string(res.body), `"error":"unreadable"`) {
		t.Fatalf("%s", res.body)
	}
}

func TestOpsStatusStrict(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	_ = os.WriteFile(p, []byte(`{"host":"a","host":"b"}`), 0o600)
	if _, err := readOpsStatus(p); err == nil {
		t.Fatal("status com chave duplicada aceito")
	}
}
