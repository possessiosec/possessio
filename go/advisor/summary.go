// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/waf"
)

// Campaign é um grupo de eventos parecidos: mesma regra do WAF (ou mesmo motivo do gate) na mesma rota.
type Campaign struct {
	ID         string `json:"id"`
	Source     string `json:"source"` // waf | gate
	Signal     string `json:"signal"` // regra do WAF ou motivo do gate
	Route      string `json:"route"`
	Events     int    `json:"events"`
	Blocking   int    `json:"blocking"`
	Severity   string `json:"severity,omitempty"`
	AIPriority int    `json:"ai_priority,omitempty"`
	AIWhy      string `json:"ai_why,omitempty"`
}

// SummaryReport é a F3: só leitura, para a console.
type SummaryReport struct {
	Format      string     `json:"format"`
	GeneratedAt string     `json:"generated_at"`
	WAFMatches  int        `json:"waf_matches"`
	GateDenies  int        `json:"gate_denies"`
	Campaigns   []Campaign `json:"campaigns"`
	AISummary   string     `json:"ai_summary,omitempty"`
	AINote      string     `json:"ai_note"`
}

// MaxCampaigns é quantas campanhas o resumo leva.
const MaxCampaigns = 30

// Campaigns agrupa o log do WAF e as recusas do gate. Determinístico; endereços nunca entram.
func Campaigns(wafLog, gateLog io.Reader) ([]Campaign, int, int, error) {
	by := map[string]*Campaign{}
	add := func(src, sig, route string, blocking bool, sev string) {
		k := src + "|" + sig + "|" + route
		c := by[k]
		if c == nil {
			c = &Campaign{Source: src, Signal: sig, Route: route, Severity: sev}
			by[k] = c
		}
		c.Events++
		if blocking {
			c.Blocking++
		}
	}
	nw, ng := 0, 0
	if wafLog != nil {
		if err := lines(wafLog, func(l string) {
			m, ok := waf.ParseWAFLine(l)
			if !ok {
				return
			}
			nw++
			add("waf", fmt.Sprintf("rule %d", m.Rule), RouteKey("ANY", m.Path), m.Blocking(), m.Severity)
		}); err != nil {
			return nil, 0, 0, err
		}
	}
	if gateLog != nil {
		if err := lines(gateLog, func(l string) {
			m, err := jsonstrict.ParseObject(strings.TrimSpace(l))
			if err != nil {
				return
			}
			d, _ := m["decision"].(string)
			if d == "" || d == "allow" {
				return
			}
			reason, _ := m["reason"].(string)
			route, _ := m["route"].(string)
			htm, _ := m["htm"].(string)
			if reason == "" {
				reason = d
			}
			ng++
			add("gate", clip(reason, 64), RouteKey(htm, route), d == "deny", "")
		}); err != nil {
			return nil, 0, 0, err
		}
	}
	out := make([]Campaign, 0, len(by))
	for _, c := range by {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Events != out[j].Events {
			return out[i].Events > out[j].Events
		}
		return out[i].Source+out[i].Signal+out[i].Route < out[j].Source+out[j].Signal+out[j].Route
	})
	if len(out) > MaxCampaigns {
		out = out[:MaxCampaigns]
	}
	for i := range out {
		out[i].ID = fmt.Sprintf("c%02d", i+1)
	}
	return out, nw, ng, nil
}

var summarySchema = Obj(map[string]*Schema{
	"summary": Str(1200, "summary of the period for an administrator, plain language"),
	"priorities": Arr(10, Obj(map[string]*Schema{
		"campaign": Str(8, "campaign id from the data"),
		"priority": Int(1, 10, "1 is look first"),
		"why":      Str(400, "why to look at it"),
	})),
})

const summaryTask = `Task: these are grouped security events of a protected application for one period (WAF rule ` +
	`matches and gate refusals per route, with counts). Write a short summary for an administrator and say which ` +
	`campaigns to look at first and why. Refer to campaigns only by the ids in the data. Do not recommend loosening ` +
	`any protection; this is read-only.`

// RunSummary é a F3.
func (a *Advisor) RunSummary(ctx context.Context, wafLog, gateLog io.Reader) (*SummaryReport, error) {
	cs, nw, ng, err := Campaigns(wafLog, gateLog)
	if err != nil {
		return nil, err
	}
	rep := &SummaryReport{Format: "possessio-advisor-summary/1", GeneratedAt: a.Now().UTC().Format(time.RFC3339),
		WAFMatches: nw, GateDenies: ng, Campaigns: cs}
	if len(cs) == 0 {
		return rep, nil
	}
	obj, err := a.Ask(ctx, FeatSummary, summaryTask, map[string]any{"campaigns": cs}, summarySchema, 2048)
	if err != nil {
		rep.AINote = aiNote(err)
		return rep, nil
	}
	idx := map[string]int{}
	for i, c := range cs {
		idx[c.ID] = i
	}
	ok := true
	for _, p := range ga(obj, "priorities") {
		i, has := idx[gs(p, "campaign")]
		if !has {
			ok = false
			continue
		}
		rep.Campaigns[i].AIPriority = gi(p, "priority")
		rep.Campaigns[i].AIWhy = gs(p, "why")
	}
	rep.AISummary = gs(obj, "summary")
	rep.AINote = OpinionNote
	a.Draft(FeatSummary, ok, "unknown_campaign")
	return rep, nil
}
