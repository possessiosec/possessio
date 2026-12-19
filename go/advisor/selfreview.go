// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"bufio"
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/telemetry"
)

// SelfFinding é um achado da revisão do código do próprio Possessio (F9). Roda na CI do projeto, nunca na
// instalação do cliente; é consultivo: não substitui CodeQL, gosec, govulncheck nem a revisão humana.
type SelfFinding struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Severity    string `json:"severity"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Suggestion  string `json:"suggestion"`
	From        string `json:"from"` // ai | govulncheck
}

// SelfReport é a F9.
type SelfReport struct {
	Format      string        `json:"format"`
	GeneratedAt string        `json:"generated_at"`
	Files       int           `json:"files"`
	Findings    []SelfFinding `json:"findings"`
	Dropped     int           `json:"dropped_out_of_diff"`
	AINote      string        `json:"ai_note"`
}

type diffFile struct {
	name    string
	text    strings.Builder
	changed map[int]bool // linhas novas acrescentadas ou mudadas
}

var hunkRe = regexp.MustCompile(`^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,([0-9]+))? @@`)

// ParseDiff separa um diff unificado por arquivo, guardando as linhas mudadas. Linha com cara de segredo vira
// marcador antes de qualquer envio.
func ParseDiff(diff string) []*diffFile {
	var files []*diffFile
	var cur *diffFile
	line := 0
	sc := bufio.NewScanner(strings.NewReader(diff))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		switch {
		case strings.HasPrefix(l, "+++ "):
			name := strings.TrimPrefix(strings.TrimPrefix(l, "+++ "), "b/")
			if name == "/dev/null" {
				cur = nil
				continue
			}
			cur = &diffFile{name: name, changed: map[int]bool{}}
			files = append(files, cur)
			continue
		case strings.HasPrefix(l, "--- "), strings.HasPrefix(l, "diff --git"), strings.HasPrefix(l, "index "):
			continue
		}
		if cur == nil {
			continue
		}
		if m := hunkRe.FindStringSubmatch(l); m != nil {
			line, _ = strconv.Atoi(m[1])
			fmt.Fprintf(&cur.text, "%s\n", l)
			continue
		}
		if telemetry.LooksSecret(l) {
			l = l[:1] + MarkSecret
		}
		switch {
		case strings.HasPrefix(l, "+"):
			cur.changed[line] = true
			fmt.Fprintf(&cur.text, "%5d %s\n", line, l)
			line++
		case strings.HasPrefix(l, "-"):
			fmt.Fprintf(&cur.text, "      %s\n", l)
		default:
			fmt.Fprintf(&cur.text, "%5d %s\n", line, l)
			line++
		}
	}
	return files
}

var selfSchema = Obj(map[string]*Schema{
	"findings": Arr(30, Obj(map[string]*Schema{
		"file":        Str(300, "file path exactly as in the diff"),
		"line":        Int(1, 10000000, "new line number shown in the diff"),
		"severity":    Enum("severity", "low", "medium", "high", "critical"),
		"category":    Str(64, "short category, for example injection, authz, crypto, race, input-validation"),
		"description": Str(600, "the problem"),
		"suggestion":  Str(600, "how to fix it"),
	})),
})

const selfTask = `Task: review this change to the source code of a security product for security bugs only ` +
	`(injection, authentication or authorisation mistakes, crypto misuse, unchecked input, integer conversion, races, ` +
	`fail-open paths, secrets). Report only problems on added lines, with the new line number shown. Do not report style. ` +
	`If nothing is wrong, return an empty list.`

// ParseGovulncheck lê a saída JSON do govulncheck (objetos em sequência) e devolve os OSV com chamada alcançável.
func ParseGovulncheck(raw string) []SelfFinding {
	var out []SelfFinding
	seen := map[string]bool{}
	dec := raw
	for _, chunk := range splitJSONStream(dec) {
		m, err := jsonstrict.ParseObject(chunk)
		if err != nil {
			continue
		}
		f, _ := m["finding"].(map[string]any)
		if f == nil {
			continue
		}
		id, _ := f["osv"].(string)
		trace, _ := f["trace"].([]any)
		if id == "" || len(trace) == 0 || seen[id] {
			continue
		}
		fr, _ := trace[0].(map[string]any)
		if fn, _ := fr["function"].(string); fn == "" {
			continue // só módulo ou pacote, sem chamada
		}
		seen[id] = true
		fixed, _ := f["fixed_version"].(string)
		out = append(out, SelfFinding{File: "go.mod", Line: 1, Severity: "high", Category: "dependency", From: "govulncheck",
			Description: id + " reachable from the code", Suggestion: "update to " + fixed})
	}
	return out
}

// splitJSONStream separa objetos JSON de nível de topo concatenados.
func splitJSONStream(s string) []string {
	var out []string
	depth, start := 0, -1
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			depth--
			if depth == 0 && start >= 0 {
				out = append(out, s[start:i+1])
				start = -1
			}
		}
	}
	return out
}

// RunSelfReview é a F9: um pedido por arquivo do diff (até o teto do lote); achado fora de linha mudada é
// descartado.
func (a *Advisor) RunSelfReview(ctx context.Context, diff, govulncheck string) (*SelfReport, error) {
	files := ParseDiff(diff)
	rep := &SelfReport{Format: "possessio-advisor-self-review/1", GeneratedAt: a.Now().UTC().Format(time.RFC3339),
		Files: len(files), AINote: OpinionNote}
	if govulncheck != "" {
		rep.Findings = append(rep.Findings, ParseGovulncheck(govulncheck)...)
	}
	byName := map[string]*diffFile{}
	for _, f := range files {
		byName[f.name] = f
	}
	for _, f := range files {
		if len(f.changed) == 0 {
			continue
		}
		text := f.text.String()
		if len(text) > MaxPromptBytes-4096 {
			text = clip(text, MaxPromptBytes-4096)
		}
		obj, err := a.Ask(ctx, FeatSelfReview, selfTask, map[string]any{"file": f.name, "diff": text}, selfSchema, 4096)
		if err != nil {
			rep.AINote = aiNote(err)
			if err == ErrBudget || err == ErrBatch || err == ErrDisabled {
				break
			}
			continue
		}
		for _, x := range ga(obj, "findings") {
			df := byName[gs(x, "file")]
			if df == nil || !df.changed[gi(x, "line")] {
				rep.Dropped++
				continue
			}
			rep.Findings = append(rep.Findings, SelfFinding{File: gs(x, "file"), Line: gi(x, "line"), Severity: gs(x, "severity"),
				Category: gs(x, "category"), Description: gs(x, "description"), Suggestion: gs(x, "suggestion"), From: "ai"})
		}
	}
	a.Draft(FeatSelfReview, rep.Dropped == 0, "outside_diff")
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		r := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
		return r[rep.Findings[i].Severity] < r[rep.Findings[j].Severity]
	})
	return rep, nil
}

// Markdown devolve o relatório para um comentário de CI ou leitura humana.
func (r *SelfReport) Markdown() string {
	var b strings.Builder
	b.WriteString("## Possessio advisor: security review (AI opinion, not verified)\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
		return b.String()
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "- **%s** `%s:%d` (%s, %s): %s  \n  Suggestion: %s\n", f.Severity, f.File, f.Line, f.Category,
			f.From, mdText(f.Description), mdText(f.Suggestion))
	}
	return b.String()
}

func mdText(s string) string {
	return strings.NewReplacer("\n", " ", "`", "'", "<", "&lt;", ">", "&gt;").Replace(s)
}
