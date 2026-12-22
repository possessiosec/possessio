// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/advisor"
)

func advisorSteps(t *testing.T, body []byte) (setupOut, map[string]setupStep) {
	t.Helper()
	var out setupOut
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	m := map[string]setupStep{}
	for _, s := range out.Steps {
		m[s.ID] = s
	}
	return out, m
}

// BK-LLM44, ST-1013: the assistant asks whether there is an OpenAI key and hands over the command that reads it on
// the server; the key has no place in the request, and a configuration already applied is not replaced.
func TestSetupOpenAIKey(t *testing.T) {
	r, ck := newAppsRig(t)
	adv := filepath.Join(r.dir, "advisor")
	if err := os.Mkdir(adv, 0o700); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.AdvisorConfigDir = adv
	put := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(adv, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	body := func(a any) map[string]any {
		b := setupBody(map[string]any{"provider": "native", "when": "under-attack"}, map[string]any{"provider": "none"})
		if a != nil {
			b["advisor"] = a
		}
		return b
	}
	openai := map[string]any{"provider": "openai", "language": "pt-BR"}

	if v := r.do("GET", "/api/setup", nil, ck, nil); !strings.Contains(string(v.body), `"advisor":{"applied":false,"key":"unknown"}`) {
		t.Fatalf("%s", v.body)
	}
	for _, a := range []any{nil, map[string]any{"provider": "none"}} {
		p := r.do("POST", "/api/setup/preview", body(a), ck, nil)
		if _, m := advisorSteps(t, p.body); p.code != 200 || m["advisor_key"].ID != "" || m["advisor_apply"].ID != "" {
			t.Fatalf("not asked for: %d %s", p.code, p.body)
		}
	}
	p := r.do("POST", "/api/setup/preview", body(openai), ck, nil)
	out, m := advisorSteps(t, p.body)
	if p.code != 200 || m["advisor_key"].Command != AdvisorKeyCommand || m["advisor_key"].File != "" || m["advisor_apply"].Command != AdvisorApplyCommand {
		t.Fatalf("%d %s", p.code, p.body)
	}
	if k, a := slices.IndexFunc(out.Steps, func(s setupStep) bool { return s.ID == "advisor_key" }), len(out.Steps)-1; k != a-1 || out.Steps[a].ID != "advisor_apply" {
		t.Fatalf("the key goes before the configuration, both last: %+v", out.Steps)
	}
	if !slices.Contains(out.Warnings, "advisor_external") {
		t.Fatalf("warnings %v", out.Warnings)
	}
	c, err := advisor.ParseConfig([]byte(m["advisor_apply"].File))
	if err != nil || c.Language != "pt-BR" || c.Provider.APIKeyRef != "secret:"+advisor.SecretAPIKey {
		t.Fatalf("%v %+v", err, c)
	}
	for _, bad := range []any{"openai", map[string]any{"provider": "openai", "key": "sk-x"}, map[string]any{"provider": "other"}, map[string]any{"provider": 1}, map[string]any{"language": "xx"}} {
		if p := r.do("POST", "/api/setup/preview", body(bad), ck, nil); p.code != 400 {
			t.Errorf("%v accepted: %d", bad, p.code)
		}
	}
	put("advisor.status", "key=set pseudonym=set timer=off\n")
	p = r.do("POST", "/api/setup/preview", body(openai), ck, nil)
	if _, m = advisorSteps(t, p.body); m["advisor_key"].ID != "" || m["advisor_apply"].ID == "" {
		t.Fatalf("key already saved: %s", p.body)
	}
	put("advisor.json", "{}")
	put("advisor.status", "key=missing pseudonym=set timer=off\n")
	p = r.do("POST", "/api/setup/preview", body(openai), ck, nil)
	if _, m = advisorSteps(t, p.body); m["advisor_key"].ID == "" || m["advisor_apply"].ID != "" {
		t.Fatalf("configuration in place must stay: %s", p.body)
	}
}

// Without an advisor folder the assistant neither shows the advisor nor asks for it; a folder it cannot read counts
// as a configuration in place, so the default never replaces one the console could not see.
func TestSetupOpenAIKeyEdges(t *testing.T) {
	r, ck := newAppsRig(t)
	body := setupBody(map[string]any{"provider": "native", "when": "under-attack"}, map[string]any{"provider": "none"})
	body["advisor"] = map[string]any{"provider": "openai", "language": "en"}
	if v := r.do("GET", "/api/setup", nil, ck, nil); strings.Contains(string(v.body), `"advisor"`) {
		t.Fatalf("advisor shown without its folder: %s", v.body)
	}
	p := r.do("POST", "/api/setup/preview", body, ck, nil)
	if _, m := advisorSteps(t, p.body); p.code != 200 || m["advisor_key"].ID != "" || m["advisor_apply"].ID != "" {
		t.Fatalf("advisor steps without its folder: %d %s", p.code, p.body)
	}
	// A path the console cannot look into (here a file where the folder should be: ENOTDIR, also for root).
	adv := filepath.Join(r.dir, "advisor")
	if err := os.WriteFile(adv, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.AdvisorConfigDir = adv
	p = r.do("POST", "/api/setup/preview", body, ck, nil)
	if _, m := advisorSteps(t, p.body); p.code != 200 || m["advisor_apply"].ID != "" {
		t.Fatalf("unreadable advisor folder treated as empty: %s", p.body)
	}
}
