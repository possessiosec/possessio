// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/waf"
	"possessiosec.com/possessio/go/waf/vpatch"
)

// Faixa de ids das regras propostas pelo conselheiro, dentro da faixa de patch virtual (BK-EX57). O operador
// escolhe a entrada, preenche datas e canário e assina, como no catálogo (BK-EX60).
const (
	AdvisorRuleMin = 9590000
	AdvisorRuleMax = 9599999
)

// Vector é um pedido de evidência ou de controle, no formato do catálogo de patches.
type Vector struct {
	Method      string      `json:"method"`
	Path        string      `json:"path"`
	ContentType string      `json:"contentType"`
	Body        string      `json:"body"`
	Headers     [][2]string `json:"headers"`
}

func (v Vector) request() waf.Request {
	h := [][2]string{{":method", strings.ToUpper(v.Method)}, {":path", v.Path}, {":authority", "app.example.com"},
		{"x-request-id", "advisor-replay"}, {"user-agent", "possessio-advisor-replay"}}
	for _, x := range v.Headers {
		n := strings.ToLower(x[0])
		if n == "" || strings.HasPrefix(n, ":") || n == "host" || n == "content-length" || n == "x-request-id" {
			continue
		}
		h = append(h, [2]string{n, x[1]})
	}
	if v.ContentType != "" {
		h = append(h, [2]string{"content-type", v.ContentType})
	}
	return waf.Request{Headers: h, Body: []byte(v.Body)}
}

// BuiltinControls são pedidos comuns que nenhum patch do conselheiro pode recusar, além dos controles do admin.
var BuiltinControls = []Vector{
	{Method: "GET", Path: "/"},
	{Method: "GET", Path: "/index.html"},
	{Method: "GET", Path: "/search?q=blue+shoes&page=2"},
	{Method: "GET", Path: "/api/v1/items/123?fields=name,price"},
	{Method: "POST", Path: "/login", ContentType: "application/x-www-form-urlencoded", Body: "user=maria&remember=on"},
	{Method: "POST", Path: "/api/v1/orders", ContentType: "application/json", Body: `{"sku":"ABC-1234","quantity":2,"note":"leave at the door, please"}`},
	{Method: "PUT", Path: "/api/v1/profile", ContentType: "application/json", Body: `{"name":"José da Silva","city":"São Paulo"}`},
	{Method: "GET", Path: "/static/app.js"},
}

// ParsePentest lê achados possessio-pentest/1 (go/deceive/finding) como evidência.
func ParsePentest(raw []byte) ([]Vector, error) {
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil || m["format"] != "possessio-pentest/1" {
		return nil, errors.New("advisor: achados possessio-pentest/1 inválidos")
	}
	list, _ := m["findings"].([]any)
	var out []Vector
	for _, it := range list {
		f, _ := it.(map[string]any)
		rq, _ := f["request"].(map[string]any)
		if rq == nil {
			continue
		}
		v := Vector{}
		v.Method, _ = rq["method"].(string)
		v.Path, _ = rq["target"].(string)
		v.Body, _ = rq["body"].(string)
		hs, _ := rq["headers"].([]any)
		for _, h := range hs {
			p, _ := h.([]any)
			if len(p) != 2 {
				continue
			}
			n, _ := p[0].(string)
			val, _ := p[1].(string)
			if strings.EqualFold(n, "content-type") {
				v.ContentType = val
				continue
			}
			v.Headers = append(v.Headers, [2]string{n, val})
		}
		if v.Method == "" || !strings.HasPrefix(v.Path, "/") {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

// ParseControls lê pedidos de controle do admin: {"format":"possessio-advisor-controls/1","controls":[Vector…]}.
func ParseControls(raw []byte) ([]Vector, error) {
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil || m["format"] != "possessio-advisor-controls/1" {
		return nil, errors.New("advisor: controles inválidos")
	}
	list, _ := m["controls"].([]any)
	var out []Vector
	for _, it := range list {
		o, _ := it.(map[string]any)
		v := Vector{}
		v.Method, _ = o["method"].(string)
		v.Path, _ = o["path"].(string)
		v.ContentType, _ = o["contentType"].(string)
		v.Body, _ = o["body"].(string)
		hs, _ := o["headers"].([]any)
		for _, h := range hs {
			p, _ := h.([]any)
			if len(p) == 2 {
				n, _ := p[0].(string)
				val, _ := p[1].(string)
				v.Headers = append(v.Headers, [2]string{n, val})
			}
		}
		if v.Method != "" && strings.HasPrefix(v.Path, "/") {
			out = append(out, v)
		}
	}
	return out, nil
}

var vpatchSchema = Obj(map[string]*Schema{
	"patches": Arr(3, Obj(map[string]*Schema{
		"name":        Str(40, "short lowercase slug, letters digits and hyphens"),
		"msg":         Str(100, "one-line rule message, ASCII, no quotes"),
		"explanation": Str(800, "what the rule blocks and why, plain language"),
		"risk":        Str(400, "what legitimate traffic it could block"),
		"phase":       Int(1, 2, "1 headers and URI only, 2 also body"),
		"conditions": Arr(4, Obj(map[string]*Schema{
			"variable": Enum("ModSecurity variable", "ARGS", "ARGS_NAMES", "REQUEST_URI", "REQUEST_FILENAME", "REQUEST_BODY",
				"REQUEST_HEADERS", "REQUEST_METHOD", "QUERY_STRING"),
			"selector": Str(64, "header or argument name for REQUEST_HEADERS or ARGS, empty for all"),
			"operator": Enum("operator", "rx", "contains", "pm", "beginsWith", "endsWith", "streq", "detectSQLi", "detectXSS"),
			"argument": Str(240, "operator argument, printable ASCII, no double quotes; empty for detectSQLi and detectXSS"),
			"transforms": Arr(4, Enum("transformation", "lowercase", "urlDecodeUni", "htmlEntityDecode", "compressWhitespace",
				"removeNulls", "normalizePath", "base64Decode", "cmdLine")),
		})),
	})),
})

const vpatchTask = `Task: the requests in the data were captured from attackers (deception zone and WAF evidence). ` +
	`Propose at most three ModSecurity rule conditions that would deny these attacks while letting normal traffic ` +
	`through. The rule can only deny; there is no way to allow, skip or disable anything. All conditions of one ` +
	`patch must match (they are chained). Prefer specific patterns over broad ones. A person reviews the result and ` +
	`automatic checks replay the attack and normal traffic before anything is used.`

var (
	slugRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	selectorRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	asciiRe    = regexp.MustCompile(`^[\x20-\x7e]*$`)
)

// PatchDraft é um patch proposto e o resultado dos validadores.
type PatchDraft struct {
	ID          string   `json:"id"`
	Group       string   `json:"group"`
	Rules       []string `json:"rules"`
	Explanation string   `json:"ai_explanation"`
	Risk        string   `json:"ai_risk"`
	Accepted    bool     `json:"accepted"`
	Rejected    string   `json:"rejected_by,omitempty"`
	Blocked     int      `json:"evidence_blocked"`
	Evidence    int      `json:"evidence_total"`
	Controls    int      `json:"controls_total"`
	Vectors     []Vector `json:"-"`
	CtrlVectors []Vector `json:"-"`
}

// VPatchReport é o rascunho da F1.
type VPatchReport struct {
	Format      string       `json:"format"`
	GeneratedAt string       `json:"generated_at"`
	Groups      int          `json:"groups"`
	Patches     []PatchDraft `json:"patches"`
	AINote      string       `json:"ai_note"`
}

func ruleID(seed string, used map[int]bool) int {
	s := sha256.Sum256([]byte(seed))
	n := AdvisorRuleMin + int(binary.BigEndian.Uint32(s[:4])%uint32(AdvisorRuleMax-AdvisorRuleMin+1))
	for used[n] {
		n++
		if n > AdvisorRuleMax {
			n = AdvisorRuleMin
		}
	}
	used[n] = true
	return n
}

// ComposeRules monta o texto SecRule a partir das condições: o texto do modelo nunca é colado (BK-LLM33). Toda
// regra só nega com 403; a allowlist do vpatch confere o resultado.
func ComposeRules(id int, msg string, phase int, conds []map[string]any) ([]string, error) {
	if len(conds) == 0 {
		return nil, errors.New("sem condição")
	}
	msg = strings.NewReplacer("'", "", `"`, "", `\`, "", ",", " ").Replace(msg)
	if !asciiRe.MatchString(msg) || strings.TrimSpace(msg) == "" {
		msg = "possessio advisor draft"
	}
	var rules []string
	for i, c := range conds {
		v := gs(c, "variable")
		if sel := gs(c, "selector"); sel != "" {
			if !selectorRe.MatchString(sel) || (v != "ARGS" && v != "REQUEST_HEADERS") {
				return nil, errors.New("selector")
			}
			v += ":" + sel
		}
		op := gs(c, "operator")
		arg := gs(c, "argument")
		var operator string
		switch op {
		case "detectSQLi", "detectXSS":
			operator = "@" + op
		default:
			if arg == "" || !asciiRe.MatchString(arg) || strings.Contains(arg, `"`) || strings.HasSuffix(arg, `\`) {
				return nil, errors.New("argumento")
			}
			operator = "@" + op + " " + arg
		}
		acts := []string{}
		if i == 0 {
			acts = append(acts, fmt.Sprintf("id:%d", id), fmt.Sprintf("phase:%d", phase), "deny", "status:403", "log",
				"msg:'"+msg+"'", "tag:'possessio-advisor'")
		}
		acts = append(acts, "t:none")
		for _, t := range gss(c, "transforms") {
			acts = append(acts, "t:"+t)
		}
		if i < len(conds)-1 {
			acts = append(acts, "chain")
		}
		rules = append(rules, fmt.Sprintf(`SecRule %s "%s" "%s"`, v, operator, strings.Join(acts, ",")))
	}
	return rules, nil
}

type nopLog struct{}

func (nopLog) Printf(string, ...any) {}

// ReplayPatch confere o patch no Coraza real, com o CRS em monitor: recusa toda evidência com regra dele e não
// recusa nenhum controle (BK-LLM34, como o teste do catálogo). Devolve quantas evidências recusou.
func ReplayPatch(rules []string, evidence, controls []Vector) (int, string) {
	ids, err := vpatch.CheckRules(rules)
	if err != nil {
		return 0, "allowlist"
	}
	for _, id := range ids {
		if id < AdvisorRuleMin || id > AdvisorRuleMax {
			return 0, "id_range"
		}
	}
	pkg := &vpatch.Package{ID: "advisor-draft", Serial: 1, Rules: rules, RuleIDs: ids}
	in, err := waf.NewInspectorWithPatches(waf.Default(waf.ModeMonitor), nopLog{}, []waf.ActivePatch{{Pkg: pkg, Mode: waf.ModeEnforce}})
	if err != nil {
		return 0, "compile"
	}
	mine := map[int]bool{}
	for _, id := range ids {
		mine[id] = true
	}
	blocked := 0
	for _, v := range evidence {
		if got := in.Inspect(v.request()); got.Block && mine[got.Rule] {
			blocked++
		}
	}
	for _, v := range controls {
		if got := in.Inspect(v.request()); got.Block {
			return blocked, "control_blocked"
		}
	}
	if blocked < len(evidence) {
		return blocked, "evidence_passes"
	}
	return blocked, ""
}

func (a *Advisor) redactVector(v Vector) map[string]any {
	var hs [][2]string
	for _, h := range v.Headers {
		n, val := a.Red.Header(h[0], h[1])
		hs = append(hs, [2]string{n, val})
	}
	return map[string]any{"method": strings.ToUpper(v.Method), "target": a.Red.Target(v.Path),
		"content_type": a.Red.Text(v.ContentType), "body": a.Red.Body(v.ContentType, []byte(v.Body)), "headers": hs}
}

// RunVPatch é a F1: agrupa a evidência por rota, pede regras à IA, monta o texto, valida e devolve só o que passou
// em tudo como aceito. Sem IA não há rascunho novo: a fábrica determinística do engano segue como está.
func (a *Advisor) RunVPatch(ctx context.Context, evidence, controls []Vector) (*VPatchReport, error) {
	rep := &VPatchReport{Format: "possessio-advisor-vpatch/1", GeneratedAt: a.Now().UTC().Format(time.RFC3339), AINote: OpinionNote}
	ctrl := append(append([]Vector(nil), BuiltinControls...), controls...)
	groups := map[string][]Vector{}
	for _, v := range evidence {
		k := RouteKey(v.Method, v.Path)
		if len(groups[k]) < 20 {
			groups[k] = append(groups[k], v)
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(groups[keys[i]]) != len(groups[keys[j]]) {
			return len(groups[keys[i]]) > len(groups[keys[j]])
		}
		return keys[i] < keys[j]
	})
	rep.Groups = len(keys)
	used := map[int]bool{}
	for _, k := range keys {
		ev := groups[k]
		data := map[string]any{"route": k, "requests": func() []map[string]any {
			var out []map[string]any
			for _, v := range ev {
				out = append(out, a.redactVector(v))
			}
			return out
		}()}
		obj, err := a.Ask(ctx, FeatVPatch, vpatchTask, data, vpatchSchema, 4096)
		if err != nil {
			rep.AINote = aiNote(err)
			if err == ErrBudget || err == ErrBatch || err == ErrDisabled {
				break
			}
			continue
		}
		for _, p := range ga(obj, "patches") {
			name := gs(p, "name")
			if !slugRe.MatchString(name) {
				name = "draft"
			}
			d := PatchDraft{ID: "advisor-" + name, Group: k, Explanation: gs(p, "explanation"), Risk: gs(p, "risk"),
				Evidence: len(ev), Controls: len(ctrl)}
			id := ruleID(k+"|"+name, used)
			rules, err := ComposeRules(id, gs(p, "msg"), gi(p, "phase"), ga(p, "conditions"))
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
			a.Draft(FeatVPatch, d.Accepted, d.Rejected)
			rep.Patches = append(rep.Patches, d)
		}
	}
	return rep, nil
}

// Catalog devolve os patches aceitos no formato do catálogo (possessio-vpatch-catalog/1), para o operador
// escolher, preencher datas e canário e assinar como no catálogo de 2026. Fica só na instalação: tem a evidência.
func (r *VPatchReport) Catalog() map[string]any {
	var ps []map[string]any
	for _, d := range r.Patches {
		if !d.Accepted {
			continue
		}
		ps = append(ps, map[string]any{"id": d.ID, "cves": []string{}, "components": []string{"application"},
			"rules": d.Rules, "vectors": d.Vectors, "controls": d.CtrlVectors})
	}
	if ps == nil {
		ps = []map[string]any{}
	}
	return map[string]any{"format": "possessio-vpatch-catalog/1", "patches": ps}
}
