// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/panel"
	"possessiosec.com/possessio/go/telemetry/syslog"
)

// The SIEM screen drives the real telemetry panel API: add, edit, pause,
// resume and delete a destination; the telemetry records the operator via the
// console and the console records the change in its own trail.
func TestSIEMDestinationsThroughTheConsole(t *testing.T) {
	st, err := panel.OpenStore(filepath.Join(t.TempDir(), "siem.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var actors []string
	h := panel.Handler(panel.Options{Store: st, Lab: true,
		Emit: func(e telemetry.Raw) {
			if a, ok := e.Attrs["actor"].(string); ok {
				mu.Lock()
				actors = append(actors, a)
				mu.Unlock()
			}
		},
		Actor: func(r *http.Request) (string, error) { // stands for mTLS + ActorDelegatedBy
			if op := r.Header.Get(panel.DelegatedActorHeader); op != "" {
				return "CN=possessio-console via " + op, nil
			}
			return "", errors.New("no actor")
		},
		Apply: func([]syslog.Destination) {}})
	tel := httptest.NewServer(h)
	defer tel.Close()

	r := newRig(t, "")
	r.srv.cfg.Telemetry = &Telemetry{BaseURL: tel.URL}
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	dest := json.RawMessage(`{"id":"splunk","enabled":true,"transport":"tls","host":"siem.example.com","port":6514,"format":"json"}`)
	steps := []struct {
		op      string
		version int64
		want    int
		dest    json.RawMessage
	}{
		{"create", 0, 201, dest},
		{"pause", 1, 200, nil},
		{"resume", 2, 200, nil},
		{"replace", 3, 200, json.RawMessage(strings.Replace(string(dest), "6514", "6515", 1))},
		{"replace", 1, 412, dest},
		{"delete", 4, 204, nil},
	}
	for _, s := range steps {
		res := r.do("POST", "/api/siem/change", map[string]interface{}{"op": s.op, "id": "splunk", "version": s.version, "destination": s.dest}, c, nil)
		if res.code != s.want {
			t.Fatalf("%s v%d: %d %s", s.op, s.version, res.code, res.body)
		}
	}
	list := r.do("GET", "/api/siem", nil, c, nil)
	if list.code != 200 || !strings.Contains(string(list.body), `"configured":true`) {
		t.Fatalf("list %d %s", list.code, list.body)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(actors) == 0 || actors[0] != "CN=possessio-console via operador" {
		t.Fatalf("telemetry actors %v", actors)
	}
	if !strings.Contains(r.log.String(), `"event":"siem_pause"`) || !strings.Contains(r.log.String(), `"event":"siem_delete"`) {
		t.Fatalf("console trail: %s", r.log)
	}
	if code := r.do("POST", "/api/siem/change", map[string]interface{}{"op": "drop_table", "id": "splunk"}, c, nil).code; code != 400 {
		t.Fatalf("unknown op: %d", code)
	}
	if code := r.do("POST", "/api/siem/change", map[string]interface{}{"op": "delete", "id": "../x"}, c, nil).code; code != 400 {
		t.Fatalf("bad id: %d", code)
	}
}

func TestSIEMNotConfigured(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	if res := r.do("GET", "/api/siem", nil, c, nil); res.code != 200 || !strings.Contains(string(res.body), `"configured":false`) {
		t.Fatalf("%d %s", res.code, res.body)
	}
	if code := r.do("POST", "/api/siem/change", map[string]interface{}{"op": "pause", "id": "x", "version": 1}, c, nil).code; code != http.StatusConflict {
		t.Fatalf("change without telemetry: %d", code)
	}
}
