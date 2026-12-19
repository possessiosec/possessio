// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/guard"
	"possessiosec.com/possessio/go/jsonstrict"
)

// ContractReport é o rascunho de contrato do guard (F5): convertido de forma determinística da descrição OpenAPI,
// sempre em monitor e "partial", conferido pelo compilador do guard e assinado por pessoas no fluxo do guard.
type ContractReport struct {
	Format      string         `json:"format"`
	GeneratedAt string         `json:"generated_at"`
	Contract    map[string]any `json:"contract"`
	Skipped     []string       `json:"skipped_routes"`
	Comments    []Comment      `json:"comments"`
	AINote      string         `json:"ai_note"`
}

var (
	appNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	pathRe    = regexp.MustCompile(`^/[A-Za-z0-9._~/{}-]*$`)
	formatMap = map[string]string{"uuid": "uuid", "date": "date", "date-time": "date-time"}
)

const maxContractRoutes = 200

type oapi struct {
	root map[string]any
}

func (o oapi) deref(v any, depth int) map[string]any {
	m, _ := v.(map[string]any)
	if m == nil || depth > 8 {
		return nil
	}
	ref, _ := m["$ref"].(string)
	if ref == "" {
		return m
	}
	const p = "#/components/schemas/"
	if !strings.HasPrefix(ref, p) {
		return nil
	}
	comps, _ := o.root["components"].(map[string]any)
	schemas, _ := comps["schemas"].(map[string]any)
	return o.deref(schemas[strings.TrimPrefix(ref, p)], depth+1)
}

func num64(v any) (float64, bool) {
	switch x := v.(type) {
	case int64:
		return float64(x), true
	case float64:
		return x, true
	}
	return 0, false
}

func (o oapi) schema(v any, depth int) (map[string]any, bool) {
	s := o.deref(v, depth)
	if s == nil || depth > 6 {
		return nil, false
	}
	t, _ := s["type"].(string)
	out := map[string]any{}
	if n, _ := s["nullable"].(bool); n {
		out["nullable"] = true
	}
	setNat := func(from, to string) {
		if f, ok := num64(s[from]); ok && f >= 0 && f == float64(int64(f)) {
			out[to] = int64(f)
		}
	}
	switch t {
	case "string":
		out["type"] = "string"
		setNat("minLength", "min_length")
		setNat("maxLength", "max_length")
		if p, ok := s["pattern"].(string); ok && p != "" && len(p) <= 256 {
			out["pattern"] = strings.TrimSuffix(strings.TrimPrefix(p, "^"), "$")
		}
		if f, ok := s["format"].(string); ok && formatMap[f] != "" {
			out["format"] = formatMap[f]
		}
		if e, ok := s["enum"].([]any); ok && len(e) > 0 && len(e) <= 64 {
			var vals []any
			for _, x := range e {
				if str, ok := x.(string); ok {
					vals = append(vals, str)
				}
			}
			if len(vals) == len(e) {
				out["enum"] = vals
			}
		}
	case "integer", "number":
		out["type"] = t
		for _, k := range []string{"minimum", "maximum"} {
			if f, ok := num64(s[k]); ok {
				if t == "integer" {
					out[k] = int64(f)
				} else {
					out[k] = f
				}
			}
		}
	case "boolean":
		out["type"] = "boolean"
	case "array":
		out["type"] = "array"
		it, ok := o.schema(s["items"], depth+1)
		if !ok {
			return nil, false
		}
		out["items"] = it
		setNat("minItems", "min_items")
		setNat("maxItems", "max_items")
	case "object", "":
		props, _ := s["properties"].(map[string]any)
		if t == "" && props == nil {
			return nil, false
		}
		out["type"] = "object"
		ps := map[string]any{}
		for k, pv := range props {
			sub, ok := o.schema(pv, depth+1)
			if !ok {
				return nil, false
			}
			ps[k] = sub
		}
		out["properties"] = ps
		if r, ok := s["required"].([]any); ok && len(r) > 0 {
			out["required"] = r
		}
	default:
		return nil, false
	}
	return out, true
}

// ContractFromOpenAPI converte uma descrição OpenAPI 3 em JSON no formato possessio-guard/1. Rota que não converte
// ou que o compilador do guard recusa fica de fora, com o motivo.
func ContractFromOpenAPI(raw []byte, app, release string) (map[string]any, []string, error) {
	if !appNameRe.MatchString(app) || release == "" || len(release) > 64 {
		return nil, nil, errors.New("advisor: aplicação ou release inválida")
	}
	root, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return nil, nil, errors.New("advisor: OpenAPI precisa ser JSON estrito")
	}
	if v, _ := root["openapi"].(string); !strings.HasPrefix(v, "3.") {
		return nil, nil, errors.New("advisor: só OpenAPI 3")
	}
	o := oapi{root: root}
	paths, _ := root["paths"].(map[string]any)
	pk := make([]string, 0, len(paths))
	for p := range paths {
		pk = append(pk, p)
	}
	sort.Strings(pk)
	var routes []any
	var skipped []string
	for _, p := range pk {
		item, _ := paths[p].(map[string]any)
		for _, method := range []string{"get", "post", "put", "patch", "delete"} {
			op, ok := item[method].(map[string]any)
			if !ok {
				continue
			}
			name := strings.ToUpper(method) + " " + p
			if !pathRe.MatchString(p) || len(routes) >= maxContractRoutes {
				skipped = append(skipped, name+": path")
				continue
			}
			r, why := o.route(strings.ToUpper(method), p, item, op)
			if why != "" {
				skipped = append(skipped, name+": "+why)
				continue
			}
			if _, err := guard.CompileContracts(mustJSON(contractDoc(app, release, []any{r}))); err != nil {
				skipped = append(skipped, name+": guard")
				continue
			}
			routes = append(routes, r)
		}
	}
	if len(routes) == 0 {
		return nil, skipped, errors.New("advisor: nenhuma rota convertida")
	}
	doc := contractDoc(app, release, routes)
	if _, err := guard.CompileContracts(mustJSON(doc)); err != nil {
		return nil, skipped, errors.New("advisor: o guard recusou o conjunto")
	}
	return doc, skipped, nil
}

func contractDoc(app, release string, routes []any) map[string]any {
	return map[string]any{"format": guard.Format, "application": app, "release": release, "contract_set": "partial",
		"mode": "monitor", "routes": routes}
}

func mustJSON(v any) []byte {
	b, _ := marshal(v)
	return b
}

func (o oapi) route(method, path string, item, op map[string]any) (map[string]any, string) {
	r := map[string]any{"method": method, "path": path}
	params := map[string]any{}
	add := func(list any) {
		a, _ := list.([]any)
		for _, x := range a {
			pm := o.deref(x, 0)
			if pm == nil {
				continue
			}
			name, _ := pm["name"].(string)
			if name == "" {
				continue
			}
			in, _ := pm["in"].(string)
			params[in+"\x00"+name] = pm
		}
	}
	add(item["parameters"])
	add(op["parameters"])
	pathP, query := map[string]any{}, map[string]any{}
	for k, pv := range params {
		in, name, _ := strings.Cut(k, "\x00")
		pm := pv.(map[string]any)
		s, ok := o.schema(pm["schema"], 0)
		if !ok {
			return nil, "parameter " + name
		}
		switch in {
		case "path":
			pathP[name] = s
		case "query":
			query[name] = s
		}
	}
	if len(pathP) > 0 {
		r["path_params"] = pathP
	}
	if len(query) > 0 {
		r["query"] = query
	}
	if rb := o.deref(op["requestBody"], 0); rb != nil {
		content, _ := rb["content"].(map[string]any)
		ct := ""
		for _, c := range []string{"application/json", "application/x-www-form-urlencoded"} {
			if _, ok := content[c]; ok {
				ct = c
				break
			}
		}
		if ct == "" {
			cts := make([]string, 0, len(content))
			for c := range content {
				cts = append(cts, c)
			}
			sort.Strings(cts)
			if len(cts) == 0 {
				return nil, "requestBody"
			}
			r["content_type"] = cts[0]
			r["body"] = "opaque"
		} else {
			mt, _ := content[ct].(map[string]any)
			s, ok := o.schema(mt["schema"], 0)
			if !ok || s["type"] != "object" {
				return nil, "requestBody schema"
			}
			r["content_type"] = ct
			r["body"] = s
		}
	}
	return r, ""
}

const contractTask = `Task: this is a draft input contract generated from an API description. It will run in monitor ` +
	`mode and people sign it before it blocks anything. Point out fields that look too permissive (free text without ` +
	`length, missing enumerations, identifiers without format) or routes that look internal. You can only comment. ` +
	`Use route as "METHOD path" exactly as in the data and name for a field, or empty.`

// RunContractDraft é a parte de contrato da F5.
func (a *Advisor) RunContractDraft(ctx context.Context, openapi []byte, app, release string) (*ContractReport, error) {
	doc, skipped, err := ContractFromOpenAPI(openapi, app, release)
	if err != nil {
		return nil, err
	}
	rep := &ContractReport{Format: "possessio-advisor-contract/1", GeneratedAt: a.Now().UTC().Format(time.RFC3339),
		Contract: doc, Skipped: skipped}
	routes := map[string]map[string]any{}
	for _, r := range doc["routes"].([]any) {
		m := r.(map[string]any)
		routes[m["method"].(string)+" "+m["path"].(string)] = m
		if suspiciousRoute.MatchString(m["path"].(string)) {
			rep.Comments = append(rep.Comments, Comment{Route: m["method"].(string) + " " + m["path"].(string),
				Severity: "medium", From: "rule", Concern: "route looks administrative or internal"})
		}
	}
	obj, err := a.Ask(ctx, FeatFlow, contractTask, map[string]any{"contract": doc}, commentSchema, 4096)
	if err != nil {
		rep.AINote = aiNote(err)
		return rep, nil
	}
	ok := true
	for _, c := range ga(obj, "comments") {
		if _, has := routes[gs(c, "route")]; !has {
			ok = false
			continue
		}
		rep.Comments = append(rep.Comments, Comment{Route: gs(c, "route"), Name: gs(c, "name"), Severity: sev(gs(c, "severity")),
			Concern: gs(c, "concern"), From: "ai"})
	}
	rep.AINote = OpinionNote
	a.Draft(FeatFlow, ok, "unknown_reference")
	return rep, nil
}
