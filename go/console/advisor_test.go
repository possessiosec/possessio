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

	"possessiosec.com/possessio/go/advisor"
	"possessiosec.com/possessio/go/console/collectorlog"
	"possessiosec.com/possessio/go/console/internal/softauthn"
)

func newAdvisorRig(t *testing.T, cfgDir, stateDir string) *rig {
	t.Helper()
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	st := collectorlog.NewStore()
	log := &strings.Builder{}
	srv, err := New(Config{Origin: origin, StateDir: dir, Store: st, Source: collectorlog.NewTailer(filepath.Join(dir, "none.jsonl"), st),
		Heartbeat: time.Minute, Now: clk.now, Log: log, AdvisorConfigDir: cfgDir, AdvisorStateDir: stateDir})
	if err != nil {
		t.Fatal(err)
	}
	return &rig{t: t, srv: srv, h: srv.Handler(), clk: clk, store: st, dir: dir}
}

// BK-CO33, BK-LLM42; ST-1013: the AI advisor screen shows the advisor.json in force, whether the API key is set
// (never its value: the console cannot read it), the budget and the drafts; the form prepares advisor.json with the
// key only as a reference and refuses a "key" field. Nothing is written on the server.
func TestAdvisorScreen(t *testing.T) {
	r := newAdvisorRig(t, "", "")
	ck := r.enroll(softauthn.New("localhost", origin), "ana")
	v := r.do("GET", "/api/advisor", nil, ck, nil)
	if v.code != 200 || !strings.Contains(string(v.body), `"configured":false`) {
		t.Fatalf("%d %s", v.code, v.body)
	}

	cfgDir, stateDir := t.TempDir(), t.TempDir()
	r = newAdvisorRig(t, cfgDir, stateDir)
	ck = r.enroll(softauthn.New("localhost", origin), "ana")
	v = r.do("GET", "/api/advisor", nil, ck, nil)
	if v.code != 200 || !strings.Contains(string(v.body), `"applied":false`) || !strings.Contains(string(v.body), `"key":"unknown"`) {
		t.Fatalf("%d %s", v.code, v.body)
	}

	// The form: OpenAI, two features, a server ceiling. A body with the key itself is refused.
	req := map[string]any{"preset": "openai", "model": "gpt-6-luna", "reasoning_effort": "xhigh", "currency": "BRL",
		"input_per_mtok": 0.55, "output_per_mtok": 2.75, "money_per_day": 5, "money_per_week": 25, "money_per_month": 80,
		"features": map[string]any{"routes": map[string]any{"enabled": true, "tokens_per_day": 100000}, "summary": map[string]any{"enabled": true, "tokens_per_day": 50000}}}
	p := r.do("POST", "/api/advisor/preview", req, ck, nil)
	var out struct {
		File     string   `json:"advisor_file"`
		Key      string   `json:"key_command"`
		Apply    string   `json:"apply_command"`
		Warnings []string `json:"warnings"`
	}
	if p.code != 200 || json.Unmarshal(p.body, &out) != nil {
		t.Fatalf("%d %s", p.code, p.body)
	}
	c, err := advisor.ParseConfig([]byte(out.File))
	if err != nil || c.Provider.APIKeyRef != "secret:advisor-api-key" || c.Budget.MoneyPerMonth != 80 || out.Key != AdvisorKeyCommand || out.Apply != AdvisorApplyCommand {
		t.Fatalf("%v %s", err, out.File)
	}
	if !strings.Contains(strings.Join(out.Warnings, ","), "external_data") {
		t.Fatalf("%v", out.Warnings)
	}
	req["key"] = "sk-proj-abcdefghijklmnopqrstuvwxyz"
	if p := r.do("POST", "/api/advisor/preview", req, ck, nil); p.code != 400 || strings.Contains(string(p.body), "sk-proj") {
		t.Fatalf("key accepted: %d %s", p.code, p.body)
	}
	if ents, _ := os.ReadDir(cfgDir); len(ents) != 0 {
		t.Fatal("the console wrote on the server")
	}

	// advisor.sh applied it and wrote the status; the advisor ran a batch.
	if err := os.WriteFile(filepath.Join(cfgDir, "advisor.json"), []byte(out.File), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "advisor.status"), []byte("key=set pseudonym=set timer=on last_run=2026-12-13T11:00:00Z last_result=ok sk=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "budget.json"), []byte(`{"day":"2026-12-13","week":"2026-W50","month":"2026-12","tokens":{"routes":1200},"money":{"routes":0.01},"total":{"day":0.01,"week":0.01,"month":0.01}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "events.jsonl"), []byte(`{"v":1,"event":"advisor.call","feature":"routes"}`+"\n"+`{"v":1,"event":"advisor.draft","feature":"routes"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stateDir, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "out", "routes-20261213T1100.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	v = r.do("GET", "/api/advisor", nil, ck, nil)
	for _, want := range []string{`"applied":true`, `"key":"set"`, `"timer":"on"`, `"model":"gpt-6-luna"`, `"preset":"openai"`, `"reasoning_effort":"xhigh"`,
		`"money_per_month":80`, `"routes-20261213T1100.json"`, `"call":1`, `"draft":1`, `"week":"2026-W50"`} {
		if !strings.Contains(string(v.body), want) {
			t.Fatalf("no %s in %s", want, v.body)
		}
	}
	if strings.Contains(string(v.body), "sk=") {
		t.Fatal("unknown status field passed through")
	}
	// An invalid advisor.json is reported, not shown.
	if err := os.WriteFile(filepath.Join(cfgDir, "advisor.json"), []byte(`{"format":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := r.do("GET", "/api/advisor", nil, ck, nil); !strings.Contains(string(v.body), `"error":"invalid"`) {
		t.Fatalf("%s", v.body)
	}
}
