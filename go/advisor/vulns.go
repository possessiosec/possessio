// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Component é um item do inventário da aplicação protegida, declarado pelo admin (F7 é passiva: não manda pedido).
type Component struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Version   string `json:"version"`
}

// Advisory é o pedaço de um aviso OSV que a F7 usa.
type Advisory struct {
	ID       string
	Aliases  []string
	Summary  string
	Severity string // CRITICAL | HIGH | MODERATE | MEDIUM | LOW | ""
	affected []osvAffected
}

type osvAffected struct {
	name, ecosystem string
	versions        []string
	ranges          [][]osvEvent
}

type osvEvent struct{ kind, version string }

// VulnMatch é um aviso que alcança um componente do inventário, com o prazo da política de resposta.
type VulnMatch struct {
	Advisory     string      `json:"advisory"`
	CVEs         []string    `json:"cves"`
	Component    Component   `json:"component"`
	Severity     string      `json:"severity"`
	Exploited    bool        `json:"exploited"`
	FixDeadline  string      `json:"fix_deadline"`
	PatchBy      string      `json:"virtual_patch_deadline,omitempty"`
	AIRelevant   string      `json:"ai_relevant,omitempty"`
	AIWhy        string      `json:"ai_why,omitempty"`
	Patch        *PatchDraft `json:"patch,omitempty"`
	PatchWarning string      `json:"patch_warning,omitempty"`
}

// VulnReport é a F7.
type VulnReport struct {
	Format      string      `json:"format"`
	GeneratedAt string      `json:"generated_at"`
	Matches     []VulnMatch `json:"matches"`
	AINote      string      `json:"ai_note"`
}

// ParseInventory lê {"format":"possessio-advisor-inventory/1","components":[{"name","ecosystem","version"}]}.
func ParseInventory(raw []byte) ([]Component, error) {
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil || m["format"] != "possessio-advisor-inventory/1" {
		return nil, errors.New("advisor: inventário inválido")
	}
	list, _ := m["components"].([]any)
	var out []Component
	for _, it := range list {
		o, _ := it.(map[string]any)
		c := Component{}
		c.Name, _ = o["name"].(string)
		c.Ecosystem, _ = o["ecosystem"].(string)
		c.Version, _ = o["version"].(string)
		if c.Name != "" && len(c.Name) <= 128 && len(c.Version) <= 64 {
			out = append(out, c)
		}
	}
	return out, nil
}

// ParseOSV lê avisos OSV: um objeto, uma lista ou {"vulns":[...]}.
func ParseOSV(raw []byte) ([]Advisory, error) {
	v, err := jsonstrict.ParseValue(string(raw))
	if err != nil {
		return nil, errors.New("advisor: avisos OSV inválidos")
	}
	var list []any
	switch x := v.(type) {
	case []any:
		list = x
	case map[string]any:
		if vs, ok := x["vulns"].([]any); ok {
			list = vs
		} else {
			list = []any{x}
		}
	}
	var out []Advisory
	for _, it := range list {
		o, _ := it.(map[string]any)
		if o == nil {
			continue
		}
		a := Advisory{}
		a.ID, _ = o["id"].(string)
		a.Summary, _ = o["summary"].(string)
		if a.Summary == "" {
			d, _ := o["details"].(string)
			a.Summary = clip(d, 1500)
		}
		a.Aliases = append(a.Aliases, sliceStr(o["aliases"])...)
		if ds, ok := o["database_specific"].(map[string]any); ok {
			s, _ := ds["severity"].(string)
			a.Severity = strings.ToUpper(s)
		}
		aff, _ := o["affected"].([]any)
		for _, x := range aff {
			am, _ := x.(map[string]any)
			pk, _ := am["package"].(map[string]any)
			oa := osvAffected{versions: sliceStr(am["versions"])}
			oa.name, _ = pk["name"].(string)
			oa.ecosystem, _ = pk["ecosystem"].(string)
			rs, _ := am["ranges"].([]any)
			for _, r := range rs {
				rm, _ := r.(map[string]any)
				evs, _ := rm["events"].([]any)
				var seq []osvEvent
				for _, e := range evs {
					em, _ := e.(map[string]any)
					for _, k := range []string{"introduced", "fixed", "last_affected"} {
						if s, ok := em[k].(string); ok {
							seq = append(seq, osvEvent{k, s})
						}
					}
				}
				oa.ranges = append(oa.ranges, seq)
			}
			a.affected = append(a.affected, oa)
		}
		if a.ID != "" {
			out = append(out, a)
		}
	}
	return out, nil
}

func sliceStr(v any) []string {
	a, _ := v.([]any)
	var out []string
	for _, x := range a {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// ParseKEV lê o catálogo CISA KEV em JSON e devolve os CVEs.
func ParseKEV(raw []byte) (map[string]bool, error) {
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return nil, errors.New("advisor: KEV inválido")
	}
	out := map[string]bool{}
	list, _ := m["vulnerabilities"].([]any)
	for _, it := range list {
		o, _ := it.(map[string]any)
		if id, ok := o["cveID"].(string); ok {
			out[id] = true
		}
	}
	return out, nil
}

var numVer = regexp.MustCompile(`^v?([0-9]+(\.[0-9]+)*)`)

// cmpVersion compara versões numéricas com pontos; ok false quando alguma não é numérica.
func cmpVersion(a, b string) (int, bool) {
	ma, mb := numVer.FindStringSubmatch(a), numVer.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return 0, false
	}
	pa, pb := strings.Split(ma[1], "."), strings.Split(mb[1], ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

// affects diz se a versão cai no aviso (lista explícita ou faixa introduced/fixed/last_affected).
func (o osvAffected) affects(version string) bool {
	for _, v := range o.versions {
		if v == version {
			return true
		}
	}
	for _, seq := range o.ranges {
		in := false
		for _, e := range seq {
			if e.kind == "introduced" {
				c, ok := cmpVersion(version, e.version)
				if e.version == "0" || (ok && c >= 0) {
					in = true
				}
				continue
			}
			if !in {
				continue
			}
			c, ok := cmpVersion(version, e.version)
			if !ok {
				continue
			}
			if (e.kind == "fixed" && c >= 0) || (e.kind == "last_affected" && c > 0) {
				in = false
			}
		}
		if in {
			return true
		}
	}
	return false
}

// Deadlines aplica a tabela de prazos da resposta a vulnerabilidades (edge-vulnerability-response.md §2) a partir do
// momento em que o aviso foi visto. HTTP alcançável é a suposição para componente de aplicação web.
func Deadlines(severity string, exploited bool, seen time.Time) (fix, patch string) {
	day := 24 * time.Hour
	f := func(d time.Duration) string { return seen.Add(d).UTC().Format(time.RFC3339) }
	switch severity {
	case "CRITICAL":
		if exploited {
			return f(3 * day), f(day)
		}
		return f(7 * day), ""
	case "HIGH":
		if exploited {
			return f(7 * day), f(day)
		}
		return f(7 * day), ""
	case "MODERATE", "MEDIUM":
		return f(30 * day), ""
	}
	return "next update cycle", ""
}

// MatchVulns cruza inventário e avisos. Determinístico.
func MatchVulns(inv []Component, adv []Advisory, kev map[string]bool, seen time.Time) []VulnMatch {
	var out []VulnMatch
	for _, c := range inv {
		for _, a := range adv {
			hit := false
			for _, af := range a.affected {
				if !strings.EqualFold(af.name, c.Name) || (c.Ecosystem != "" && af.ecosystem != "" && !strings.EqualFold(af.ecosystem, c.Ecosystem)) {
					continue
				}
				if af.affects(c.Version) {
					hit = true
				}
			}
			if !hit {
				continue
			}
			m := VulnMatch{Advisory: a.ID, Component: c, Severity: a.Severity}
			for _, id := range append([]string{a.ID}, a.Aliases...) {
				if strings.HasPrefix(id, "CVE-") {
					m.CVEs = append(m.CVEs, id)
					if kev[id] {
						m.Exploited = true
					}
				}
			}
			if m.Severity == "" {
				m.Severity = "UNKNOWN"
			}
			m.FixDeadline, m.PatchBy = Deadlines(m.Severity, m.Exploited, seen)
			out = append(out, m)
		}
	}
	rank := map[string]int{"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Exploited != out[j].Exploited {
			return out[i].Exploited
		}
		if rank[out[i].Severity] != rank[out[j].Severity] {
			return rank[out[i].Severity] < rank[out[j].Severity]
		}
		return out[i].Advisory+out[i].Component.Name < out[j].Advisory+out[j].Component.Name
	})
	return out
}

var vulnSchema = Obj(map[string]*Schema{
	"relevant": Enum("does the advisory reach the routes of this application", "yes", "no", "unknown"),
	"why":      Str(600, "reason, plain language"),
	"attack_examples": Arr(3, Obj(map[string]*Schema{
		"method":       Enum("method", "GET", "POST", "PUT", "PATCH", "DELETE"),
		"path":         Str(300, "request target starting with /"),
		"content_type": Str(100, "content type or empty"),
		"body":         Str(1000, "body or empty"),
	})),
	"patch": vpatchSchema.Props["patches"].Items,
})

const vulnTask = `Task: a public advisory matches a component of a protected web application. Using only the advisory ` +
	`text and the list of application routes in the data, say whether the flaw is reachable through these routes, ` +
	`write up to three example attack requests in the style of the advisory, and propose one deny-only ModSecurity ` +
	`rule (all conditions chained) that blocks them. The rule is replayed against your examples and against normal ` +
	`traffic, and a person signs it before use.`

// RunVulns é a F7.
func (a *Advisor) RunVulns(ctx context.Context, inv []Component, adv []Advisory, kev map[string]bool, routes []string, controls []Vector) (*VulnReport, error) {
	rep := &VulnReport{Format: "possessio-advisor-vulns/1", GeneratedAt: a.Now().UTC().Format(time.RFC3339), AINote: OpinionNote}
	rep.Matches = MatchVulns(inv, adv, kev, a.Now())
	sums := map[string]string{}
	for _, x := range adv {
		sums[x.ID] = x.Summary
	}
	if len(routes) > 80 {
		routes = routes[:80]
	}
	ctrl := append(append([]Vector(nil), BuiltinControls...), controls...)
	used := map[int]bool{}
	for i := range rep.Matches {
		m := &rep.Matches[i]
		data := map[string]any{"advisory": m.Advisory, "summary": a.Red.Text(clip(sums[m.Advisory], MaxValueBytes)),
			"component": m.Component.Name, "version": m.Component.Version, "routes": routes}
		obj, err := a.Ask(ctx, FeatVulns, vulnTask, data, vulnSchema, 4096)
		if err != nil {
			rep.AINote = aiNote(err)
			if err == ErrBudget || err == ErrBatch || err == ErrDisabled {
				break
			}
			continue
		}
		m.AIRelevant, m.AIWhy = gs(obj, "relevant"), gs(obj, "why")
		var ev []Vector
		for _, x := range ga(obj, "attack_examples") {
			if p := gs(x, "path"); strings.HasPrefix(p, "/") {
				ev = append(ev, Vector{Method: gs(x, "method"), Path: p, ContentType: gs(x, "content_type"), Body: gs(x, "body")})
			}
		}
		p, _ := obj["patch"].(map[string]any)
		if len(ev) == 0 || p == nil {
			continue
		}
		name := gs(p, "name")
		if !slugRe.MatchString(name) {
			name = "vuln"
		}
		d := &PatchDraft{ID: "advisor-" + name, Group: m.Advisory, Explanation: gs(p, "explanation"), Risk: gs(p, "risk"),
			Evidence: len(ev), Controls: len(ctrl)}
		rules, err := ComposeRules(ruleID(m.Advisory+"|"+name, used), gs(p, "msg"), gi(p, "phase"), ga(p, "conditions"))
		if err != nil {
			d.Rejected = "compose"
		} else {
			d.Rules = rules
			d.Blocked, d.Rejected = ReplayPatch(rules, ev, ctrl)
		}
		d.Accepted = d.Rejected == ""
		if d.Accepted {
			d.Vectors, d.CtrlVectors = ev, ctrl
		}
		m.Patch = d
		// Os exemplos de ataque foram escritos pela IA: o patch só prova que bloqueia esses exemplos.
		m.PatchWarning = "attack examples written by the AI; test against a real exploit before signing"
		a.Draft(FeatVulns, d.Accepted, d.Rejected)
	}
	return rep, nil
}
