// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/flow"
	"possessiosec.com/possessio/go/waf/positive"
)

// Comment é uma observação sobre um rascunho aprendido. Só acrescenta alerta: nunca edita o modelo (BK-LLM32).
type Comment struct {
	Site     string `json:"site,omitempty"`
	Route    string `json:"route"`
	Name     string `json:"name,omitempty"`
	Severity string `json:"severity"`
	Concern  string `json:"concern"`
	From     string `json:"from"` // rule (determinístico) | ai (opinião da IA, não verificada)
}

// ReviewReport é a F4 ou a parte de revisão da F5.
type ReviewReport struct {
	Format      string    `json:"format"`
	GeneratedAt string    `json:"generated_at"`
	Model       string    `json:"model_fingerprint"`
	Comments    []Comment `json:"comments"`
	AINote      string    `json:"ai_note"`
}

var (
	suspiciousName  = regexp.MustCompile(`(?i)^(debug|test|is_?admin|admin|role|roles|cmd|exec|command|eval|sql|query|file|filename|path|url|uri|redirect|return_?to|returnurl|next|callback|template|include|lang|format|xml|xsl|proxy|host)$|debug|admin|passw|secret|token`)
	suspiciousRoute = regexp.MustCompile(`(?i)admin|debug|internal|actuator|console|phpmyadmin|\.git|\.env|backup|swagger|graphiql|/test`)
	syntaxClasses   = []string{"p:<", "p:>", "p:;", "p:'", "p:\"", "p:`", "p:$", "p:{", "p:|", "p:\\"}
)

func sev(s string) string {
	switch s {
	case "low", "medium", "high":
		return s
	}
	return "low"
}

// PositiveFlags são os alertas determinísticos do modelo positivo: nome com cara de depuração ou de controle,
// rota com cara de administração, e nome que aprendeu caracteres de sintaxe (um ataque aprendido como normal).
func PositiveFlags(m *positive.Model) []Comment {
	var out []Comment
	for site, s := range m.Sites {
		for rk, r := range s.Routes {
			if suspiciousRoute.MatchString(rk) {
				out = append(out, Comment{Site: site, Route: rk, Severity: "medium", From: "rule",
					Concern: "route looks administrative or internal; confirm it should be reachable from outside"})
			}
			for name, n := range r.Names {
				if suspiciousName.MatchString(name) {
					out = append(out, Comment{Site: site, Route: rk, Name: name, Severity: "medium", From: "rule",
						Concern: "parameter name looks like a debug, control or credential switch"})
				}
				var syn []string
				for _, c := range syntaxClasses {
					if n.Classes[c] {
						syn = append(syn, strings.TrimPrefix(c, "p:"))
					}
				}
				if len(syn) >= 2 {
					out = append(out, Comment{Site: site, Route: rk, Name: name, Severity: "high", From: "rule",
						Concern: "learned syntax characters " + strings.Join(syn, " ") + ": attack traffic may have been learned as normal"})
				}
			}
		}
	}
	sortComments(out)
	return out
}

func sortComments(c []Comment) {
	sort.Slice(c, func(i, j int) bool {
		a, b := c[i], c[j]
		if a.Site+a.Route+a.Name != b.Site+b.Route+b.Name {
			return a.Site+a.Route+a.Name < b.Site+b.Route+b.Name
		}
		return a.Concern < b.Concern
	})
}

// positiveShapes resume o modelo no nível shape: nomes, tipos, classes e tamanhos; os hashes de valor não saem.
func positiveShapes(m *positive.Model, limit int) []map[string]any {
	var out []map[string]any
	sites := make([]string, 0, len(m.Sites))
	for s := range m.Sites {
		sites = append(sites, s)
	}
	sort.Strings(sites)
	for _, site := range sites {
		s := m.Sites[site]
		rks := make([]string, 0, len(s.Routes))
		for rk := range s.Routes {
			rks = append(rks, rk)
		}
		sort.Strings(rks)
		for _, rk := range rks {
			if len(out) >= limit {
				return out
			}
			r := s.Routes[rk]
			var names []map[string]any
			for name, n := range r.Names {
				names = append(names, map[string]any{"name": name, "seen": n.N, "types": keys(n.Types),
					"classes": keys(n.Classes), "max_len": n.MaxLen, "distinct_values": len(n.Distinct), "ints": n.Ints})
			}
			sort.Slice(names, func(i, j int) bool { return names[i]["name"].(string) < names[j]["name"].(string) })
			out = append(out, map[string]any{"site": site, "route": rk, "media": keys(r.Media), "names": names})
		}
	}
	return out
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

var commentSchema = Obj(map[string]*Schema{
	"comments": Arr(40, Obj(map[string]*Schema{
		"site":     Str(256, "site from the data, empty when not applicable"),
		"route":    Str(300, "route exactly as in the data"),
		"name":     Str(256, "parameter or step from the data, empty for the whole route"),
		"severity": Enum("how worrying", "low", "medium", "high"),
		"concern":  Str(400, "what looks wrong, plain language"),
	})),
})

const positiveTask = `Task: this is a draft of what a protected application normally receives, learned from traffic ` +
	`(per site and route: parameter names, value types, character classes, lengths). Before it starts blocking, ` +
	`point out what looks suspicious: parameters that look like debug or admin switches, routes that look internal, ` +
	`character classes that suggest an attack was learned as normal, enumerations that should exist. You can only add ` +
	`comments; you cannot change the model. Refer only to sites, routes and names in the data.`

// RunPositiveReview é a F4.
func (a *Advisor) RunPositiveReview(ctx context.Context, raw []byte) (*ReviewReport, error) {
	m, err := positive.Parse(raw)
	if err != nil {
		return nil, err
	}
	rep := &ReviewReport{Format: "possessio-advisor-review/1", GeneratedAt: a.Now().UTC().Format(time.RFC3339),
		Model: positive.Fingerprint(raw), Comments: PositiveFlags(m)}
	obj, err := a.Ask(ctx, FeatPositive, positiveTask, map[string]any{"routes": positiveShapes(m, 60)}, commentSchema, 4096)
	if err != nil {
		rep.AINote = aiNote(err)
		return rep, nil
	}
	exists := func(site, route, name string) bool {
		s, ok := m.Sites[site]
		if !ok {
			return false
		}
		r, ok := s.Routes[route]
		if !ok {
			return false
		}
		_, has := r.Names[name]
		return name == "" || has
	}
	ok := true
	for _, c := range ga(obj, "comments") {
		if !exists(gs(c, "site"), gs(c, "route"), gs(c, "name")) {
			ok = false
			continue
		}
		rep.Comments = append(rep.Comments, Comment{Site: gs(c, "site"), Route: gs(c, "route"), Name: gs(c, "name"),
			Severity: sev(gs(c, "severity")), Concern: gs(c, "concern"), From: "ai"})
	}
	rep.AINote = OpinionNote
	a.Draft(FeatPositive, ok, "unknown_reference")
	return rep, nil
}

// ---- F5: sinal de caminho ----

var flowSchema = Obj(map[string]*Schema{
	"rules": Arr(60, Obj(map[string]*Schema{
		"class":       Str(32, "client class from the data"),
		"step":        Str(300, "step exactly as in the data"),
		"explanation": Str(500, "what the rule requires, in plain language, and whether it makes business sense"),
		"severity":    Enum("worry level if the rule looks wrong", "low", "medium", "high"),
	})),
})

const flowTask = `Task: each item is a learned rule of a web application: before an action (step) a session has ` +
	`usually visited one of the listed previous steps. Explain each rule in plain language for the person who ` +
	`approves it, and say if it looks wrong for a normal business flow. You can only explain; you cannot change ` +
	`or approve rules. Refer only to classes and steps in the data.`

// RunFlowReview é a revisão da F5: explica cada regra do modelo de caminho antes da aprovação humana (BK-F36).
func (a *Advisor) RunFlowReview(ctx context.Context, raw []byte) (*ReviewReport, error) {
	m, err := flow.ParseModel(string(raw))
	if err != nil {
		return nil, err
	}
	rep := &ReviewReport{Format: "possessio-advisor-review/1", GeneratedAt: a.Now().UTC().Format(time.RFC3339), Model: flow.Digest(raw)}
	var data []map[string]any
	classes := make([]string, 0, len(m.Classes))
	for c := range m.Classes {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	for _, c := range classes {
		steps := make([]string, 0, len(m.Classes[c]))
		for s := range m.Classes[c] {
			steps = append(steps, s)
		}
		sort.Strings(steps)
		for _, s := range steps {
			info := m.Classes[c][s]
			if info.Rule == nil {
				continue
			}
			if suspiciousRoute.MatchString(s) {
				rep.Comments = append(rep.Comments, Comment{Site: c, Route: s, Severity: "medium", From: "rule",
					Concern: "action looks administrative or internal"})
			}
			if c == flow.ClassOther {
				rep.Comments = append(rep.Comments, Comment{Site: c, Route: s, Severity: "low", From: "rule",
					Concern: "learned from non-browser clients, the easiest class to poison: review with care"})
			}
			if len(data) < 60 {
				data = append(data, map[string]any{"class": c, "step": s, "any_of": info.Rule.AnyOf,
					"coverage": info.Rule.Coverage, "sessions": info.Sessions, "origins": info.Origins})
			}
		}
	}
	if len(data) == 0 {
		return rep, nil
	}
	obj, err := a.Ask(ctx, FeatFlow, flowTask, map[string]any{"rules": data}, flowSchema, 4096)
	if err != nil {
		rep.AINote = aiNote(err)
		return rep, nil
	}
	ok := true
	for _, r := range ga(obj, "rules") {
		info, has := m.Classes[gs(r, "class")][gs(r, "step")]
		if !has || info.Rule == nil {
			ok = false
			continue
		}
		rep.Comments = append(rep.Comments, Comment{Site: gs(r, "class"), Route: gs(r, "step"), Severity: sev(gs(r, "severity")),
			Concern: gs(r, "explanation"), From: "ai"})
	}
	rep.AINote = OpinionNote
	a.Draft(FeatFlow, ok, "unknown_reference")
	return rep, nil
}
