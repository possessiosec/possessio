// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/waf/vpatch"
)

// ScopeFormat é o escopo assinado do teste ativo (F8).
const ScopeFormat = "possessio-advisor-scope/1"

// Scope é o escopo conferido: alvos e validade.
type Scope struct {
	Targets   []string
	ExpiresAt time.Time
	KeyID     string
}

// ErrScope é escopo ausente, vencido ou com assinatura que não confere.
var ErrScope = errors.New("advisor: escopo do teste ativo inválido")

// ScopeSigningInput são os bytes assinados: formato, alvos em ordem e validade, um por linha.
func ScopeSigningInput(targets []string, expires string) []byte {
	t := append([]string(nil), targets...)
	sort.Strings(t)
	return []byte(ScopeFormat + "\n" + strings.Join(t, "\n") + "\n" + expires)
}

// SignScope assina um escopo (ferramenta do operador e teste).
func SignScope(priv ed25519.PrivateKey, keyID string, targets []string, expires time.Time) []byte {
	exp := expires.UTC().Format(time.RFC3339)
	sig := ed25519.Sign(priv, ScopeSigningInput(targets, exp))
	b, _ := marshal(map[string]any{"format": ScopeFormat, "targets": targets, "expires_at": exp, "key_id": keyID,
		"signature": base64.RawURLEncoding.EncodeToString(sig)})
	return b
}

// VerifyScope confere escopo assinado por uma chave de operador (mesmo formato de chaves do vpatch).
func VerifyScope(raw []byte, keys vpatch.Keys, now time.Time) (*Scope, error) {
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil || m["format"] != ScopeFormat || len(m) != 5 {
		return nil, ErrScope
	}
	targets := sliceStr(m["targets"])
	exp, _ := m["expires_at"].(string)
	kid, _ := m["key_id"].(string)
	sigS, _ := m["signature"].(string)
	t, err := time.Parse(time.RFC3339, exp)
	if err != nil || !now.Before(t) || t.Sub(now) > 31*24*time.Hour || len(targets) == 0 || len(targets) > 16 {
		return nil, ErrScope
	}
	for _, x := range targets {
		u, err := url.Parse(x)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" && u.Path != "/" || u.User != nil {
			return nil, ErrScope
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigS)
	pub, ok := keys[kid]
	if err != nil || !ok || !ed25519.Verify(pub, ScopeSigningInput(targets, exp), sig) {
		return nil, ErrScope
	}
	return &Scope{Targets: targets, ExpiresAt: t, KeyID: kid}, nil
}

// Categorias de teste e as regras de varredura ativa do ZAP que as cobrem.
var labCategories = map[string][]int{
	"sqli":              {40018, 40019, 40020, 40021, 40022, 40024, 40027},
	"xss":               {40012, 40014, 40016, 40017},
	"path_traversal":    {6},
	"command_injection": {90020},
	"ssrf":              {40046},
	"xxe":               {90023},
	"ssti":              {90035, 90036},
	"crlf":              {40003},
}

var labSchema = Obj(map[string]*Schema{
	"cases": Arr(60, Obj(map[string]*Schema{
		"route":    Str(300, "route exactly as in the data"),
		"category": Enum("test category", "sqli", "xss", "path_traversal", "command_injection", "ssrf", "xxe", "ssti", "crlf"),
		"why":      Str(300, "why this route deserves this test"),
	})),
})

const labTask = `Task: these are routes of a web application running in an isolated lab, which its owner authorised for ` +
	`active security testing. Suggest which test categories to run on which routes, and why. Use only routes from ` +
	`the data. A scanner runs the tests; you only plan.`

// LabCase é uma sugestão de teste.
type LabCase struct {
	Route    string `json:"route"`
	Category string `json:"category"`
	Why      string `json:"ai_why"`
}

// LabPlan é a F8: o plano e o YAML do framework de automação do ZAP. O conselheiro não roda o ZAP.
type LabPlan struct {
	Format  string    `json:"format"`
	Scope   []string  `json:"scope"`
	Expires string    `json:"scope_expires_at"`
	Cases   []LabCase `json:"cases"`
	ZAPPlan string    `json:"zap_automation_yaml"`
	AINote  string    `json:"ai_note"`
}

var yamlSafe = regexp.MustCompile(`^[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]+$`)

// RunLabPlan é a F8: recusada fora de laboratório e sem escopo assinado válido.
func (a *Advisor) RunLabPlan(ctx context.Context, scopeRaw []byte, keys vpatch.Keys, routes []string) (*LabPlan, error) {
	if !a.Cfg.Lab() || !a.Enabled(FeatLab) {
		return nil, fmt.Errorf("%w: só em instalação marcada como laboratório com a funcionalidade ligada", ErrScope)
	}
	sc, err := VerifyScope(scopeRaw, keys, a.Now())
	if err != nil {
		return nil, err
	}
	for _, t := range sc.Targets {
		if !yamlSafe.MatchString(t) {
			return nil, ErrScope
		}
	}
	plan := &LabPlan{Format: "possessio-advisor-lab/1", Scope: sc.Targets, Expires: sc.ExpiresAt.UTC().Format(time.RFC3339), AINote: OpinionNote}
	known := map[string]bool{}
	for _, r := range routes {
		known[r] = true
	}
	chosen := map[string]bool{}
	obj, err := a.Ask(ctx, FeatLab, labTask, map[string]any{"routes": routes}, labSchema, 4096)
	if err != nil {
		plan.AINote = aiNote(err)
		// Sem IA, todas as categorias: o plano continua útil.
		for c := range labCategories {
			chosen[c] = true
		}
	} else {
		ok := true
		for _, c := range ga(obj, "cases") {
			if !known[gs(c, "route")] {
				ok = false
				continue
			}
			plan.Cases = append(plan.Cases, LabCase{Route: gs(c, "route"), Category: gs(c, "category"), Why: gs(c, "why")})
			chosen[gs(c, "category")] = true
		}
		a.Draft(FeatLab, ok, "unknown_route")
	}
	plan.ZAPPlan = zapYAML(sc.Targets, chosen)
	return plan, nil
}

func zapYAML(targets []string, cats map[string]bool) string {
	var b strings.Builder
	b.WriteString("# Generated by possessio-advisor for an authorised lab only. Review before running.\n")
	b.WriteString("env:\n  contexts:\n  - name: possessio-lab\n    urls:\n")
	for _, t := range targets {
		fmt.Fprintf(&b, "    - %q\n", t)
	}
	b.WriteString("    includePaths:\n")
	for _, t := range targets {
		fmt.Fprintf(&b, "    - %q\n", regexp.QuoteMeta(strings.TrimRight(t, "/"))+".*")
	}
	b.WriteString("  parameters:\n    failOnError: true\n    progressToStdout: true\n")
	b.WriteString("jobs:\n- type: passiveScan-config\n  parameters:\n    maxAlertsPerRule: 10\n")
	b.WriteString("- type: spider\n  parameters:\n    context: possessio-lab\n    maxDuration: 5\n")
	b.WriteString("- type: activeScan\n  parameters:\n    context: possessio-lab\n    maxScanDurationInMins: 60\n")
	b.WriteString("  policyDefinition:\n    defaultStrength: medium\n    defaultThreshold: 'off'\n    rules:\n")
	names := make([]string, 0, len(cats))
	for c := range cats {
		names = append(names, c)
	}
	sort.Strings(names)
	var ids []int
	for _, c := range names {
		ids = append(ids, labCategories[c]...)
	}
	sort.Ints(ids)
	for _, id := range ids {
		fmt.Fprintf(&b, "    - id: %d\n      strength: medium\n      threshold: medium\n", id)
	}
	b.WriteString("- type: report\n  parameters:\n    template: traditional-json\n    reportFile: possessio-lab-report\n")
	return b.String()
}
