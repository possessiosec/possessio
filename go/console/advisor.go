// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/advisor"
	"possessiosec.com/possessio/go/jsonstrict"
)

// AI advisor (S-0067, BK-CO33, BK-LLM42): the optional LLM that reads logs and drafts protections. The screen shows
// the advisor.json in force (provider, model, features, budget), whether the API key is set, the last batch, the
// budget used and the drafts waiting for review; the form prepares a new advisor.json. As in every other screen, the
// console never writes on the server and never sees a secret: the key is typed on the server, without echo, by
// deploy/container/advisor.sh key, and the console only reads "set" or "missing" from the status file that script
// writes.

// Advisor commands, run by an admin on the server.
const (
	AdvisorKeyCommand    = "sudo /opt/possessio/current/deploy/container/advisor.sh key"
	AdvisorApplyCommand  = "sudo /opt/possessio/current/deploy/container/advisor.sh apply advisor.json"
	AdvisorRunCommand    = "sudo /opt/possessio/current/deploy/container/advisor.sh run"
	AdvisorStatusCommand = "sudo /opt/possessio/current/deploy/container/advisor.sh status"
	AdvisorOffCommand    = "sudo /opt/possessio/current/deploy/container/advisor.sh off"
)

// advisorStatus is what advisor.sh recorded in <config dir>/advisor.status.
type advisorStatus struct {
	Key        string `json:"key"`       // set, missing, unknown
	Pseudonym  string `json:"pseudonym"` // set, missing, unknown
	Timer      string `json:"timer"`     // on, off, unknown
	LastRun    string `json:"last_run,omitempty"`
	LastResult string `json:"last_result,omitempty"` // ok, failed, budget, skipped
}

func (s *Server) advisorStatus() advisorStatus {
	st := advisorStatus{Key: "unknown", Pseudonym: "unknown", Timer: "unknown"}
	raw, err := readCapped(filepath.Join(s.cfg.AdvisorConfigDir, "advisor.status"), 4<<10)
	if err != nil {
		return st
	}
	for _, f := range strings.Fields(string(raw)) {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "key", "pseudonym":
			if v == "set" || v == "missing" {
				if k == "key" {
					st.Key = v
				} else {
					st.Pseudonym = v
				}
			}
		case "timer":
			if v == "on" || v == "off" {
				st.Timer = v
			}
		case "last_run":
			if t, perr := time.Parse(time.RFC3339, v); perr == nil {
				st.LastRun = t.UTC().Format(time.RFC3339)
			}
		case "last_result":
			switch v {
			case "ok", "failed", "budget", "skipped":
				st.LastResult = v
			}
		}
	}
	return st
}

// advisorBudget reads the advisor's budget.json (tokens today, money this month, per feature).
func (s *Server) advisorBudget() map[string]any {
	raw, err := readCapped(filepath.Join(s.cfg.AdvisorStateDir, "budget.json"), 1<<20)
	if err != nil {
		return nil
	}
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return nil
	}
	out := map[string]any{}
	for _, k := range []string{"day", "week", "month"} {
		if v, ok := m[k].(string); ok && len(v) <= 10 {
			out[k] = v
		}
	}
	for _, k := range []string{"tokens", "money", "total"} {
		if t, ok := m[k].(map[string]any); ok {
			mm := map[string]any{}
			for name, v := range t {
				if len(name) <= 32 {
					mm[name] = v
				}
			}
			out[k] = mm
		}
	}
	return out
}

// advisorEvents counts the last events of events.jsonl by type (call, call_failed, draft, draft_rejected, budget).
func (s *Server) advisorEvents() map[string]int {
	raw, err := readTail(filepath.Join(s.cfg.AdvisorStateDir, "events.jsonl"), 256<<10)
	if err != nil {
		return nil
	}
	out := map[string]int{}
	for _, line := range strings.Split(string(raw), "\n") {
		m, err := jsonstrict.ParseObject(line)
		if err != nil {
			continue
		}
		t, _ := m["event"].(string)
		switch t {
		case "advisor.call", "advisor.call_failed", "advisor.draft", "advisor.draft_rejected", "advisor.budget":
			out[strings.TrimPrefix(t, "advisor.")]++
		}
	}
	return out
}

type advisorDraft struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified string `json:"modified"`
}

// advisorDrafts lists the newest drafts in <state>/out (name, size, time); the console never applies them.
func (s *Server) advisorDrafts() []advisorDraft {
	ents, err := os.ReadDir(filepath.Join(s.cfg.AdvisorStateDir, "out"))
	if err != nil {
		return nil
	}
	var out []advisorDraft
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".json") && !strings.HasSuffix(e.Name(), ".md") && !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, advisorDraft{Name: e.Name(), Size: fi.Size(), Modified: fi.ModTime().UTC().Format(time.RFC3339)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Modified > out[j].Modified })
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

func describeAdvisor(c *advisor.Config) map[string]any {
	u, _ := url.Parse(c.Provider.BaseURL)
	preset := advisor.PresetLocal
	switch {
	case c.Provider.BaseURL == advisor.OpenAIBaseURL:
		preset = advisor.PresetOpenAI
	case len(c.Provider.AllowedHosts) > 0:
		preset = advisor.PresetOther
	}
	feats := map[string]any{}
	for name, f := range c.Features {
		feats[name] = map[string]any{"enabled": f.Enabled, "external": f.External, "data": f.Data,
			"tokens_per_day": f.TokensPerDay, "money_per_month": f.MoneyPerMonth}
	}
	return map[string]any{"preset": preset, "base_url": c.Provider.BaseURL, "host": u.Hostname(), "model": c.Provider.Model,
		"uses_key": c.Provider.APIKeyRef != "", "language": c.Language, "environment": c.Environment,
		"reasoning_effort": c.Provider.ReasoningEffort,
		"budget":           map[string]any{"money_per_day": c.Budget.MoneyPerDay, "money_per_week": c.Budget.MoneyPerWeek, "money_per_month": c.Budget.MoneyPerMonth},
		"price":            map[string]any{"currency": c.Price.Currency, "input_per_mtok": c.Price.InputPerMTok, "output_per_mtok": c.Price.OutputPerMTok},
		"features":         feats}
}

func (s *Server) advisorView(w http.ResponseWriter, r *http.Request, _ string) {
	out := map[string]any{"configured": s.cfg.AdvisorConfigDir != "", "features": advisor.ConsoleFeatures,
		"key_command": AdvisorKeyCommand, "apply_command": AdvisorApplyCommand, "run_command": AdvisorRunCommand,
		"status_command": AdvisorStatusCommand, "off_command": AdvisorOffCommand, "openai_base_url": advisor.OpenAIBaseURL,
		"reasoning_efforts": advisor.ReasoningEfforts}
	if s.cfg.AdvisorConfigDir == "" {
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["status"] = s.advisorStatus()
	raw, err := readCapped(filepath.Join(s.cfg.AdvisorConfigDir, "advisor.json"), 64<<10)
	switch {
	case errors.Is(err, os.ErrNotExist):
		out["applied"] = false
	case err != nil:
		out["error"] = "unreadable"
	default:
		c, perr := advisor.ParseConfig(raw)
		if perr != nil {
			out["error"] = "invalid"
		} else {
			out["applied"] = true
			out["config"] = describeAdvisor(c)
		}
	}
	if s.cfg.AdvisorStateDir != "" {
		out["budget"] = s.advisorBudget()
		out["events"] = s.advisorEvents()
		out["drafts"] = s.advisorDrafts()
	}
	writeJSON(w, http.StatusOK, out)
}

// advisorPreview checks the form and returns the advisor.json, the commands and the warnings. Nothing is written.
func (s *Server) advisorPreview(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	root, err := jsonstrict.ParseObject(string(body))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	form, err := advisor.ParseForm(root)
	if err != nil {
		fail(w, http.StatusBadRequest, "form")
		return
	}
	file, warnings, err := form.Render()
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, "config")
		return
	}
	if warnings == nil {
		warnings = []string{}
	}
	out := map[string]any{"advisor_file": string(file), "apply_command": AdvisorApplyCommand, "run_command": AdvisorRunCommand,
		"warnings": warnings}
	for _, x := range warnings {
		if x == "key_needed" {
			out["key_command"] = AdvisorKeyCommand
		}
	}
	on := []string{}
	for _, n := range advisor.ConsoleFeatures {
		if f, ok := form.Features[n]; ok && f.Enabled {
			on = append(on, n)
		}
	}
	s.audit("advisor_prepared", op, "ok", "preset="+form.Preset+" features="+strings.Join(on, ","))
	writeJSON(w, http.StatusOK, out)
}
