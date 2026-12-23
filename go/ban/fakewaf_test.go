// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// fakeWAF is the entrypoint ruleset of the http_request_firewall_custom phase of one zone, with the plan's rule limit
// and Cloudflare's expression limit. id "" means the zone has no entrypoint yet (GET answers 404).
type fakeWAF struct {
	id      string
	rules   []map[string]any
	limit   int // rules in the phase, every owner together (Free 5, Pro 20); 0 = 20
	creates int // POSTs that created a rule
	deny    int // status for every write of a rule (403: a token without Zone WAF · Edit); 0 = none
	// failRead and failWrite are statuses answered, one per request, to the next reads (GET) or writes of the
	// rulesets API before serving normally; garble answers the next reads with 200 and a body that is not JSON, and
	// notRuleset answers reads with success and a result that is not a ruleset.
	failRead, failWrite []int
	garble              int
	notRuleset          bool
}

func (w *fakeWAF) ruleset() map[string]any {
	rules := w.rules
	if rules == nil {
		rules = []map[string]any{}
	}
	return map[string]any{"id": w.id, "name": "default", "kind": "zone", "phase": "http_request_firewall_custom", "rules": rules}
}

// addWAFRule puts a rule in the entrypoint as if it was written at Cloudflare (by the admin or by a former run).
func (f *fakeCF) addWAFRule(action, expr, desc string, enabled bool, updated time.Time) string {
	if f.waf.id == "" {
		f.waf.id = newID()
	}
	id := newID()
	f.waf.rules = append(f.waf.rules, map[string]any{"id": id, "action": action, "expression": expr, "description": desc,
		"enabled": enabled, "last_updated": updated.UTC().Format(time.RFC3339Nano), "version": "1"})
	return id
}

func (f *fakeCF) wafRule(id string) map[string]any {
	for _, x := range f.waf.rules {
		if x["id"] == id {
			return x
		}
	}
	return nil
}

type wafIn struct {
	Action      string `json:"action"`
	Expression  string `json:"expression"`
	Description string `json:"description"`
	Enabled     *bool  `json:"enabled"`
}

// check answers like Cloudflare for a rule it would refuse: unknown action, expression too long, plan limit.
func (f *fakeCF) checkWAF(in wafIn, adding bool) (int, string) {
	limit := f.waf.limit
	if limit == 0 {
		limit = 20
	}
	switch {
	case in.Action != "block" && in.Action != "managed_challenge":
		return 20021, "invalid action"
	case in.Expression == "" || len(in.Expression) > 4096:
		return 20120, "expression too long"
	case strings.Count(in.Expression, "(") != strings.Count(in.Expression, ")"):
		return 20124, "filter parsing error"
	case adding && len(f.waf.rules) >= limit:
		return 20090, "exceeded maximum number of rules in the phase http_request_firewall_custom"
	}
	return 0, ""
}

func (f *fakeCF) serveWAF(w http.ResponseWriter, r *http.Request, reply func(int, bool, any, any, ...map[string]any)) bool {
	zone := "/zones/" + f.zone
	entry := zone + "/rulesets/phases/http_request_firewall_custom/entrypoint"
	refuse := func(code int, msg string) {
		reply(400, false, nil, nil, map[string]any{"code": code, "message": msg})
	}
	read := func() (wafIn, bool) {
		raw, _ := io.ReadAll(r.Body)
		var in wafIn
		if json.Unmarshal(raw, &in) != nil {
			refuse(10001, "bad json")
			return in, false
		}
		return in, true
	}
	newRule := func(in wafIn) map[string]any {
		en := in.Enabled == nil || *in.Enabled
		return map[string]any{"id": newID(), "action": in.Action, "expression": in.Expression, "description": in.Description,
			"enabled": en, "last_updated": time.Now().UTC().Format(time.RFC3339Nano), "version": "1"}
	}
	if strings.HasPrefix(r.URL.Path, zone+"/rulesets") {
		next := &f.waf.failWrite
		if r.Method == http.MethodGet {
			next = &f.waf.failRead
		}
		if len(*next) > 0 {
			code := (*next)[0]
			*next = (*next)[1:]
			reply(code, false, nil, nil, map[string]any{"code": 10000, "message": "simulated failure"})
			return true
		}
		if r.Method == http.MethodGet && f.waf.garble > 0 {
			f.waf.garble--
			_, _ = io.WriteString(w, `{"success":true,"result":{"id":`)
			return true
		}
		if r.Method == http.MethodGet && f.waf.notRuleset {
			reply(200, true, []any{}, nil)
			return true
		}
	}
	if f.waf.deny != 0 && r.Method != http.MethodGet && strings.HasPrefix(r.URL.Path, zone+"/rulesets") {
		reply(f.waf.deny, false, nil, nil, map[string]any{"code": 10000, "message": "Authentication error"})
		return true
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == entry:
		if f.waf.id == "" {
			reply(404, false, nil, nil, map[string]any{"code": 10003, "message": "could not find entrypoint ruleset in the http_request_firewall_custom phase"})
			return true
		}
		reply(200, true, f.waf.ruleset(), nil)
	case r.Method == http.MethodPost && r.URL.Path == zone+"/rulesets":
		raw, _ := io.ReadAll(r.Body)
		var in struct {
			Kind, Phase string
			Rules       []wafIn
		}
		if json.Unmarshal(raw, &in) != nil || in.Kind != "zone" || in.Phase != "http_request_firewall_custom" {
			refuse(10001, "bad ruleset")
			return true
		}
		if f.waf.id != "" {
			refuse(10021, "a ruleset of this phase already exists")
			return true
		}
		for _, x := range in.Rules {
			if code, msg := f.checkWAF(x, true); code != 0 {
				refuse(code, msg)
				return true
			}
		}
		f.waf.id = newID()
		for _, x := range in.Rules {
			f.waf.rules = append(f.waf.rules, newRule(x))
			f.waf.creates++
		}
		reply(200, true, f.waf.ruleset(), nil)
	case f.waf.id != "" && r.Method == http.MethodPost && r.URL.Path == zone+"/rulesets/"+f.waf.id+"/rules":
		in, ok := read()
		if !ok {
			return true
		}
		if code, msg := f.checkWAF(in, true); code != 0 {
			refuse(code, msg)
			return true
		}
		f.waf.rules = append(f.waf.rules, newRule(in))
		f.waf.creates++
		reply(200, true, f.waf.ruleset(), nil)
	case f.waf.id != "" && strings.HasPrefix(r.URL.Path, zone+"/rulesets/"+f.waf.id+"/rules/"):
		id := strings.TrimPrefix(r.URL.Path, zone+"/rulesets/"+f.waf.id+"/rules/")
		for i, x := range f.waf.rules {
			if x["id"] != id {
				continue
			}
			switch r.Method {
			case http.MethodDelete:
				f.waf.rules = append(f.waf.rules[:i], f.waf.rules[i+1:]...)
			case http.MethodPatch:
				in, ok := read()
				if !ok {
					return true
				}
				if code, msg := f.checkWAF(in, false); code != 0 {
					refuse(code, msg)
					return true
				}
				nr := newRule(in)
				nr["id"] = id
				f.waf.rules[i] = nr
			default:
				reply(405, false, nil, nil)
				return true
			}
			reply(200, true, f.waf.ruleset(), nil)
			return true
		}
		reply(404, false, nil, nil, map[string]any{"code": 10003, "message": "rule not found"})
	default:
		return false
	}
	return true
}
