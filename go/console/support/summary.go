// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/telemetry/ingest"
)

// Limits of the summary.
const (
	maxRecent   = 200 // last refusals of the gate, of the WAF and of the edge
	maxPatterns = 100 // route x reason groups
	maxSamples  = 5   // request ids per group
	maxErrors   = 20  // last error lines per container or application log
	maxKeys     = 2000
)

// Count is a value and how many times it was seen.
type Count struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// Pattern groups the gate's refusals and monitor findings by what an operator
// changes to let a business flow through: route, method, mode and reason.
type Pattern struct {
	Route      string    `json:"route"`
	Method     string    `json:"method,omitempty"`
	Mode       string    `json:"mode,omitempty"`
	Decision   string    `json:"decision"` // deny or monitor_allow (would be refused in enforce)
	Reason     string    `json:"reason"`
	Status     int64     `json:"status,omitempty"`
	Count      int       `json:"count"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	SampleRIDs []string  `json:"sample_request_ids,omitempty"`
}

// Refusal is one recent decision of the gate that was not a plain allow.
type Refusal struct {
	At       time.Time `json:"at"`
	RID      string    `json:"request_id,omitempty"`
	Route    string    `json:"route"`
	Method   string    `json:"method,omitempty"`
	Mode     string    `json:"mode,omitempty"`
	Decision string    `json:"decision"`
	Reason   string    `json:"reason"`
	Status   int64     `json:"status,omitempty"`
}

// GateSummary is the gate's part.
type GateSummary struct {
	Read        bool           `json:"read"`
	Lines       int            `json:"lines"`
	Unreadable  int            `json:"unreadable_lines"`
	ChainBreaks int            `json:"chain_breaks"`
	Totals      map[string]int `json:"totals"`
	ByReason    []Count        `json:"refusals_by_reason"`
	ByRoute     []Count        `json:"refusals_by_route"`
	Patterns    []Pattern      `json:"blocked_patterns"`
	Recent      []Refusal      `json:"recent_refusals"`
	ServerError int            `json:"responses_5xx"`
}

// WAFMatch is one recent rule match.
type WAFMatch struct {
	At          time.Time `json:"at,omitempty"`
	Rule        string    `json:"rule"`
	Severity    string    `json:"severity"`
	Blocking    bool      `json:"blocking"`
	Interrupted bool      `json:"interrupted"`
	TX          string    `json:"transaction_id,omitempty"`
	Path        string    `json:"path,omitempty"`
}

// WAFSummary is the WAF's part.
type WAFSummary struct {
	Read        bool       `json:"read"`
	Mode        string     `json:"mode,omitempty"`
	ModeChanges []string   `json:"mode_changes,omitempty"`
	Alarms      []string   `json:"alarms,omitempty"`
	Matches     int        `json:"matches"`
	Blocking    int        `json:"blocking"`
	Interrupted int        `json:"interrupted"`
	TopRules    []Count    `json:"top_rules"`
	TopPaths    []Count    `json:"interrupted_by_rule_and_path"`
	Recent      []WAFMatch `json:"recent_blocking"`
}

// EdgeRefusal is one line of the edge's refusal log.
type EdgeRefusal struct {
	At     time.Time `json:"at,omitempty"`
	Code   string    `json:"code"`
	By     string    `json:"by"`
	Client string    `json:"client,omitempty"`
	RID    string    `json:"request_id,omitempty"`
}

// EdgeSummary is the edge's part (Envoy 403 and 413).
type EdgeSummary struct {
	Read     bool          `json:"read"`
	Refusals int           `json:"refusals"`
	ByCode   []Count       `json:"by_code"`
	ByWho    []Count       `json:"by_who_refused"`
	Clients  []Count       `json:"top_clients"`
	Recent   []EdgeRefusal `json:"recent"`
}

// LogSummary is what was seen in a container's or the application's output.
type LogSummary struct {
	Name       string   `json:"name"`
	Lines      int      `json:"lines"`
	Errors     int      `json:"errors"`
	Warnings   int      `json:"warnings"`
	LastErrors []string `json:"last_errors,omitempty"`
}

// Hint is a lead for whoever (or whatever) reads the package. It is a
// pointer to evidence, never a verdict: the logs decide.
type Hint struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"` // high, medium, info
	Text     string `json:"text"`     // Portuguese, for the operator
	TextEN   string `json:"text_en"`
	Evidence string `json:"evidence,omitempty"`
}

// Summary is resumo.json: what an AI reads first.
type Summary struct {
	Schema      string       `json:"schema"`
	GeneratedAt time.Time    `json:"generated_at"`
	PeriodStart time.Time    `json:"period_start"`
	PeriodEnd   time.Time    `json:"period_end"`
	Version     string       `json:"suite_version"`
	Hints       []Hint       `json:"hints"`
	Gate        GateSummary  `json:"gate"`
	WAF         WAFSummary   `json:"waf"`
	Edge        EdgeSummary  `json:"edge"`
	Containers  []LogSummary `json:"containers"`
	Apps        []LogSummary `json:"applications"`
	Missing     []string     `json:"missing_sources,omitempty"`
}

type counter map[string]int

func (c counter) add(k string) {
	if _, ok := c[k]; ok || len(c) < maxKeys {
		c[k]++
	}
}

func (c counter) top(n int) []Count {
	out := make([]Count, 0, len(c))
	for k, v := range c {
		out = append(out, Count{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Count > out[j].Count || (out[i].Count == out[j].Count && out[i].Key < out[j].Key)
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func keep[T any](s []T, v T) []T {
	s = append(s, v)
	if len(s) > maxRecent {
		s = append(s[:0:0], s[len(s)-maxRecent:]...)
	}
	return s
}

func newest[T any](in []T) []T {
	out := make([]T, len(in))
	for i, v := range in {
		out[len(in)-1-i] = v
	}
	return out
}

func sattr(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func nattr(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	}
	return 0
}

// gate reads the decision log lines (raw); text values are redacted here.
func (s *Summary) gate(lines []string, r *Redactor) {
	g := &s.Gate
	g.Read, g.Totals = true, map[string]int{}
	p := &ingest.GateLog{}
	reasons, routes := counter{}, counter{}
	groups := map[string]*Pattern{}
	var order []string
	for _, l := range lines {
		g.Lines++
		rs, err := p.Parse(l)
		if err != nil {
			g.Unreadable++
			continue
		}
		for _, x := range rs {
			if x.Type == "audit.chain_broken" {
				g.ChainBreaks++
				continue
			}
			if x.Type != "gate.decision" {
				continue
			}
			g.Totals[x.Outcome]++
			status := nattr(x.Attrs, "status")
			if status >= 500 {
				g.ServerError++
			}
			if x.Outcome == "allow" {
				continue
			}
			route := r.Text(sattr(x.Attrs, "route"))
			if route == "" {
				route = "(none)"
			}
			reason := r.Text(x.Reason)
			reasons.add(reason)
			routes.add(route)
			ref := Refusal{At: x.At, RID: sattr(x.Attrs, "rid"), Route: route, Method: sattr(x.Attrs, "method"), Mode: sattr(x.Attrs, "mode"),
				Decision: x.Outcome, Reason: reason, Status: status}
			g.Recent = keep(g.Recent, ref)
			key := strings.Join([]string{route, ref.Method, ref.Mode, ref.Decision, reason}, "\x00")
			pt := groups[key]
			if pt == nil {
				if len(groups) >= maxKeys {
					continue
				}
				pt = &Pattern{Route: route, Method: ref.Method, Mode: ref.Mode, Decision: ref.Decision, Reason: reason, Status: status, First: x.At}
				groups[key] = pt
				order = append(order, key)
			}
			pt.Count++
			if x.At.After(pt.Last) {
				pt.Last = x.At
			}
			if len(pt.SampleRIDs) < maxSamples && ref.RID != "" {
				pt.SampleRIDs = append(pt.SampleRIDs, ref.RID)
			}
		}
	}
	g.ByReason, g.ByRoute = reasons.top(50), routes.top(50)
	for _, k := range order {
		g.Patterns = append(g.Patterns, *groups[k])
	}
	sort.SliceStable(g.Patterns, func(i, j int) bool { return g.Patterns[i].Count > g.Patterns[j].Count })
	if len(g.Patterns) > maxPatterns {
		g.Patterns = g.Patterns[:maxPatterns]
	}
	g.Recent = newest(g.Recent)
}

var wafMatch = regexp.MustCompile(`possessio-waf rule=([0-9]{1,9}) severity=([a-z]{1,16}) disruptive=(true|false) tx="([A-Za-z0-9._:-]{1,128})" path="([^"]{0,256})"$`)

// waf reads possessio-waf lines (its own file, or its container output).
func (s *Summary) waf(lines []string, r *Redactor) {
	w := &s.WAF
	w.Read = true
	p := &ingest.WAF{}
	rules, paths := counter{}, counter{}
	for _, raw := range lines {
		l := stripLead(raw)
		rs, err := p.Parse(l)
		if err != nil {
			continue
		}
		for _, x := range rs {
			switch x.Type {
			case "waf.mode_change":
				w.Mode = sattr(x.Attrs, "to")
				w.ModeChanges = append(w.ModeChanges, x.At.UTC().Format(time.RFC3339)+" "+sattr(x.Attrs, "from")+" -> "+w.Mode)
			case "waf.alarm":
				if len(w.Alarms) < maxRecent {
					w.Alarms = append(w.Alarms, x.At.UTC().Format(time.RFC3339)+" "+x.Reason)
				}
				if m := sattr(x.Attrs, "mode"); m != "" {
					w.Mode = m
				}
			case "waf.match":
				w.Matches++
				rule := sattr(x.Attrs, "rules")
				rules.add(rule)
				b, _ := x.Attrs["blocking"].(bool)
				in, _ := x.Attrs["interrupted"].(bool)
				if b {
					w.Blocking++
				}
				if in {
					w.Interrupted++
				}
				if e := sattr(x.Attrs, "engine"); e != "" {
					w.Mode = e
				}
				if !b {
					continue
				}
				m := WAFMatch{At: x.At, Rule: rule, Blocking: b, Interrupted: in}
				if g := wafMatch.FindStringSubmatch(l); g != nil {
					m.Severity, m.TX, m.Path = g[2], g[4], r.Text(g[5])
				}
				if in {
					paths.add(rule + " " + m.Path)
				}
				w.Recent = keep(w.Recent, m)
			}
		}
	}
	if w.Mode == "" {
		for _, l := range lines {
			if i := strings.Index(l, "possessio-waf: mode="); i >= 0 {
				w.Mode = strings.Fields(l[i+len("possessio-waf: mode="):])[0]
			}
		}
	}
	w.TopRules, w.TopPaths, w.Recent = rules.top(20), paths.top(20), newest(w.Recent)
}

var edgeLine = regexp.MustCompile(`possessio-edge refused ip=(\S*) peer=(\S*) code=(\d{3}) by=(\S*) rid=(\S*)`)

// edge reads the Envoy refusal log (403/413 lines).
func (s *Summary) edge(lines []string, r *Redactor) {
	e := &s.Edge
	e.Read = true
	codes, who, clients := counter{}, counter{}, counter{}
	for _, l := range lines {
		g := edgeLine.FindStringSubmatch(l)
		if g == nil {
			continue
		}
		e.Refusals++
		at, _ := lineTime(l)
		client := r.ip(g[1])
		codes.add(g[3])
		who.add(g[4])
		clients.add(client)
		rid := g[5]
		if rid == "-" {
			rid = ""
		}
		e.Recent = keep(e.Recent, EdgeRefusal{At: at, Code: g[3], By: g[4], Client: client, RID: rid})
	}
	e.ByCode, e.ByWho, e.Clients, e.Recent = codes.top(10), who.top(20), clients.top(20), newest(e.Recent)
}

var (
	errWord  = regexp.MustCompile(`(?i)\b(error|erro|fatal|panic|critical|crit|emerg|alert|exception|failed|falha|falhou|refused|recusad[oa])\b`)
	warnWord = regexp.MustCompile(`(?i)\b(warn|warning|aviso|deprecated|timeout|retry|degraded)\b`)
	jsonLvl  = regexp.MustCompile(`"(?:level|severity|lvl)"\s*:\s*"([A-Za-z]+)"`)
)

// output reads a container's or the application's output (already redacted).
func output(name string, lines []string) LogSummary {
	ls := LogSummary{Name: name}
	for _, l := range lines {
		ls.Lines++
		lvl := ""
		if g := jsonLvl.FindStringSubmatch(l); g != nil {
			lvl = strings.ToLower(g[1])
		}
		switch {
		case lvl == "error" || lvl == "fatal" || lvl == "panic" || lvl == "critical" || (lvl == "" && errWord.MatchString(l)):
			ls.Errors++
			if len(l) > 600 {
				l = l[:600] + "…"
			}
			ls.LastErrors = append(ls.LastErrors, l)
			if len(ls.LastErrors) > maxErrors {
				ls.LastErrors = ls.LastErrors[1:]
			}
		case lvl == "warn" || lvl == "warning" || (lvl == "" && warnWord.MatchString(l)):
			ls.Warnings++
		}
	}
	return ls
}

// hints writes the leads, strongest first.
func (s *Summary) hints() {
	add := func(kind, sev, pt, en, ev string) {
		s.Hints = append(s.Hints, Hint{Kind: kind, Severity: sev, Text: pt, TextEN: en, Evidence: ev})
	}
	if s.Gate.ChainBreaks > 0 {
		add("gate_log_chain_broken", "high", fmt.Sprintf("O log de decisões do gate tem %d quebra(s) de encadeamento: linhas foram apagadas, editadas ou o arquivo foi trocado.", s.Gate.ChainBreaks),
			fmt.Sprintf("The gate decision log has %d chain break(s): lines were removed or edited, or the file was replaced.", s.Gate.ChainBreaks), "gate.chain_breaks")
	}
	if s.Gate.ServerError > 0 {
		add("gate_failing_closed", "high", fmt.Sprintf("O gate respondeu %d vez(es) com erro 5xx: uma dependência (cadastro, Redis, banco, chave) pode estar fora e o gate falha fechado.", s.Gate.ServerError),
			fmt.Sprintf("The gate answered 5xx %d time(s): a dependency (registry, Redis, database, key) may be down and the gate fails closed.", s.Gate.ServerError), "gate.responses_5xx, logs/conteineres/gate.log")
	}
	for i, p := range s.Gate.Patterns {
		if i >= 10 {
			break
		}
		ev := "gate.blocked_patterns[" + strconv.Itoa(i) + "]"
		if p.Decision == "deny" && p.Count >= 3 {
			add("business_flow_blocked", "high",
				fmt.Sprintf("Rota %s %s: %d recusa(s) pelo motivo %s (modo %s), de %s a %s. Se for um fluxo legítimo do negócio, confira a exigência dessa rota na tela Proteções e o aparelho ou cliente envolvido.",
					p.Method, p.Route, p.Count, p.Reason, p.Mode, p.First.UTC().Format(time.RFC3339), p.Last.UTC().Format(time.RFC3339)),
				fmt.Sprintf("Route %s %s: %d refusal(s) for %s (mode %s). If this is a legitimate business flow, check the route's requirement on the Protections screen and the device or client involved.",
					p.Method, p.Route, p.Count, p.Reason, p.Mode), ev)
		}
		if p.Decision == "monitor_allow" && p.Count >= 3 {
			add("would_block_in_enforce", "medium",
				fmt.Sprintf("Rota %s %s: %d pedido(s) passaram só porque a rota está em observação (motivo %s). Ao ligar o bloqueio, esse fluxo para.", p.Method, p.Route, p.Count, p.Reason),
				fmt.Sprintf("Route %s %s: %d request(s) passed only because the route is in monitor mode (%s). Enforcing it stops this flow.", p.Method, p.Route, p.Count, p.Reason), ev)
		}
	}
	for i, c := range s.WAF.TopPaths {
		if i >= 5 || c.Count < 3 {
			break
		}
		add("waf_interrupts_path", "medium",
			fmt.Sprintf("O WAF interrompeu %d pedido(s) com a regra e caminho %s. Se o caminho é do negócio, pode ser falso positivo: proponha uma exceção estreita (só essa regra nesse caminho) para um administrador aprovar.", c.Count, c.Key),
			fmt.Sprintf("The WAF interrupted %d request(s) on rule and path %s. If the path is a business one this may be a false positive: propose a narrow exclusion (that rule on that path) for an admin to approve.", c.Count, c.Key),
			"waf.interrupted_by_rule_and_path")
	}
	if len(s.WAF.Alarms) > 0 {
		add("waf_alarm", "high", fmt.Sprintf("O WAF registrou %d alarme(s) (arquivo de modo ilegível, regra que não compila ou chave do modelo positivo trocada).", len(s.WAF.Alarms)),
			fmt.Sprintf("The WAF raised %d alarm(s) (mode file unreadable, rules that do not compile, or positive model key mismatch).", len(s.WAF.Alarms)), "waf.alarms")
	}
	if len(s.Edge.Clients) > 0 && s.Edge.Refusals >= 20 && s.Edge.Clients[0].Count*2 >= s.Edge.Refusals {
		c := s.Edge.Clients[0]
		add("edge_one_client", "medium",
			fmt.Sprintf("Um único cliente (%s) recebeu %d de %d recusas da borda: pode ser um ataque, ou um parceiro, robô ou balanceador legítimo que está sendo barrado (e que o bloqueio automático pode banir).", c.Key, c.Count, s.Edge.Refusals),
			fmt.Sprintf("One client (%s) got %d of %d edge refusals: an attack, or a legitimate partner, bot or load balancer being refused (and possibly banned).", c.Key, c.Count, s.Edge.Refusals), "edge.top_clients")
	}
	for _, list := range [][]LogSummary{s.Containers, s.Apps} {
		for _, c := range list {
			if c.Errors > 0 {
				add("errors_in_output", "medium", fmt.Sprintf("%s: %d linha(s) de erro no período; as últimas estão no resumo.", c.Name, c.Errors),
					fmt.Sprintf("%s: %d error line(s) in the period; the last ones are in the summary.", c.Name, c.Errors), c.Name)
			}
		}
	}
	for _, m := range s.Missing {
		add("source_missing", "info", "Fonte ausente no pacote: "+m, "Source missing from the package: "+m, "manifest.json")
	}
	order := map[string]int{"high": 0, "medium": 1, "info": 2}
	sort.SliceStable(s.Hints, func(i, j int) bool { return order[s.Hints[i].Severity] < order[s.Hints[j].Severity] })
}
