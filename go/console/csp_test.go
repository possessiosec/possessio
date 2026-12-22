// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	edgecsp "possessiosec.com/possessio/go/csp"
)

// BK-CP61: the CSP screen reads the possessio-csp store and log, read-only, and offers no approval.
func TestCSPScreen(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	if res := r.do("GET", "/api/csp", nil, c, nil); res.code != 200 || !strings.Contains(string(res.body), `"configured":false`) {
		t.Fatalf("unconfigured: %s", res.body)
	}
	dir := t.TempDir()
	store := edgecsp.Store{Dir: filepath.Join(dir, "store")}
	pol := `{"version":1,"apps":[{"id":"intranet","hosts":["app.example.com"],"routes":[
	 {"prefix":"/","enforce":"default-src 'self'; script-src 'self'","learn":true,"scripts":{"mode":"enforce","approved":{"/a.js":["` + edgecsp.Digest([]byte("a")) + `"]}}}]}]}`
	if _, err := store.Approve([]byte(pol), "ana", "first", time.Now()); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "csp.jsonl")
	sink, err := edgecsp.OpenSink(log, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	v := edgecsp.Violation{Document: "/conta", Directive: "script-src-elem", Blocked: "inline", Disposition: "enforce"}
	sink.Write(edgecsp.Event{Event: "csp.violation", App: "intranet", Route: "/", Violation: &v})
	sink.Write(edgecsp.Event{Event: "csp.violation.repeat", App: "intranet", Route: "/", Count: 4, Violation: &v})
	sink.Write(edgecsp.Event{Event: "script.changed", App: "intranet", Route: "/", Path: "/a.js", Digest: edgecsp.Digest([]byte("b")), Refused: true})
	sink.Write(edgecsp.Event{Event: "csp.inventory", App: "intranet", Route: "/", Items: []edgecsp.Item{{Kind: edgecsp.KindScriptSrc, Value: "https://cdn.example.org"}}})
	_ = sink.Close()
	r.srv.cfg.CSPDir, r.srv.cfg.CSPEvents = store.Dir, log
	res := r.do("GET", "/api/csp", nil, c, nil)
	var out struct {
		Version         int            `json:"version"`
		Routes          []cspRoute     `json:"routes"`
		Violations      []cspViolation `json:"violations"`
		ViolationsTotal int            `json:"violationsTotal"`
		ScriptsRefused  int            `json:"scriptsRefused"`
		Candidates      []edgecsp.Candidate
	}
	if err := json.Unmarshal(res.body, &out); err != nil || out.Version != 1 || len(out.Routes) != 1 || out.Routes[0].Scripts != "enforce" ||
		len(out.Violations) != 1 || out.Violations[0].Count != 5 || out.ViolationsTotal != 5 || out.ScriptsRefused != 1 ||
		len(out.Candidates) != 1 || !strings.Contains(out.Candidates[0].Policy, "https://cdn.example.org") {
		t.Fatalf("%v %s", err, res.body)
	}
	// the automatic side's last round is shown as it is
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "auto-status.json"), []byte(`{"underAttack":true,"routes":[{"app":"intranet","route":"/","state":"promoted"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.CSPState = state
	if res := r.do("GET", "/api/csp", nil, c, nil); !strings.Contains(string(res.body), `"underAttack":true`) || !strings.Contains(string(res.body), `"state":"promoted"`) {
		t.Fatalf("auto: %s", res.body)
	}
	// ST-1161, BK-CP73: the edge still open after a version that enforces (automatic promotion) is flagged
	edge := filepath.Join(dir, "envoy.yaml")
	cfg := "    - name: intranet\n      domains: [\"app.example.com\"]\n      # possessio-csp:begin vhost intranet open\n      # possessio-csp:end vhost\n" +
		"  # possessio-csp:begin filter\n  failure_mode_allow: true\n  # possessio-csp:end filter\n"
	if err := os.WriteFile(edge, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.EdgeConfig = edge
	if res := r.do("GET", "/api/csp", nil, c, nil); !strings.Contains(string(res.body), `"differs":["*","intranet"]`) || !strings.Contains(string(res.body), "csp.sh edge") {
		t.Fatalf("edge differs: %s", res.body)
	}
	if err := os.WriteFile(edge, []byte(strings.ReplaceAll(strings.Replace(cfg, "true", "false", 1), "intranet open", "intranet closed")), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := r.do("GET", "/api/csp", nil, c, nil); !strings.Contains(string(res.body), `"differs":[]`) {
		t.Fatalf("edge matches: %s", res.body)
	}
	// a store edited by hand shows as an error, not as a policy
	root, err := os.OpenRoot(store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	raw, _ := root.ReadFile("versions/1.json")
	_ = root.WriteFile("versions/1.json", []byte(strings.Replace(string(raw), `"enforce"`, `"monitor"`, 1)), 0o600)
	if res := r.do("GET", "/api/csp", nil, c, nil); !strings.Contains(string(res.body), "policyError") {
		t.Fatalf("tampered store: %s", res.body)
	}
	// read-only: nothing to approve here
	if res := r.do("POST", "/api/csp", map[string]string{"approve": "1"}, c, nil); res.code != http.StatusMethodNotAllowed {
		t.Fatal("the console must not approve")
	}
}
