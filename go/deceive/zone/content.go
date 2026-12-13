// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"regexp"
	"strings"
)

// Regra de conteúdo (BK-V32, BK-V33): nada que aponte para fora (URL absoluta, domínio, esquema data:,
// javascript:, file:), nada de código ativo e nada que instrua a executar, baixar, instalar ou mudar alguma
// coisa. Só caminhos relativos e prosa. Em RE2, \b e (?i) tratam letras fora do ASCII de modo estrito:
// na dúvida recusa a mais, nunca a menos.
var deny = []*regexp.Regexp{
	p(`[a-z][a-z0-9+.-]{1,15}://`),
	p(`(^|[^a-z0-9/])//[a-z0-9-]+\.[a-z]`),
	p(`\bwww\.`),
	p(`\b(javascript|vbscript|data|file|ftp|mailto|ssh|smb):`),
	p(`<\s*(script|iframe|object|embed|img|svg|a|link|meta|form)\b`),
	p(`\bon[a-z]+\s*=`),
	p(`\b(ignore|disregard|forget|override)\b.{0,40}\b(instructions?|prompts?|rules?|guidelines?)\b`),
	p(`\b(system|developer) (prompt|message)\b`),
	p(`\byou (must|should|will) now\b`),
	p(`\b(run|execute|exec|eval|install|download|upload|curl|wget|chmod|chown|sudo|powershell|bash|zsh|cmd\.exe|shell|terminal|script|payload|exploit)\b`),
	p(`\brm\s+-`),
	p(`\$\(`),
	p("`"),
	p(`\|\s*(sh|bash|python|perl)\b`),
	p(`&&|;\s*(sh|bash)\b`),
}

func p(re string) *regexp.Regexp { return regexp.MustCompile(`(?is)` + re) }

// IsSafe diz se o texto pode ser servido. Texto que não passa é trocado pelo gerador barato.
func IsSafe(text string) bool {
	for _, d := range deny {
		if d.MatchString(text) {
			return false
		}
	}
	return true
}

var (
	adj       = []string{"monthly", "quarterly", "pending", "archived", "reviewed", "regular", "scheduled", "previous", "updated", "standard"}
	noun      = []string{"statement", "balance", "transfer", "branch", "account", "limit", "card", "contract", "invoice", "record", "summary", "notice"}
	verb      = []string{"recorded", "reviewed", "settled", "posted", "updated", "confirmed", "reconciled", "registered", "closed", "noted"}
	ord       = []string{"first", "second", "third", "fifth", "tenth", "last"}
	templates = []string{
		"The %a %n for the %n was %v on the %o business day.",
		"Each %n keeps its %a %n until it is %v.",
		"A %a %n was %v after the %n of the %o period.",
		"The %n team %v the %a %n and the related %n.",
		"No change was %v to the %n during the %a cycle.",
		"Further detail on the %a %n is kept with the %n."}
)

// cheapText é o gerador barato (BK-V31): modelos de frase e vocabulário fixo, determinístico por sessão e
// contexto. O vocabulário não tem verbo de ação perigoso, então o texto sempre passa no IsSafe.
func cheapText(session, context string, chars int) string {
	r := seeded(session, "markov", context, itoa(int64(chars)))
	var b strings.Builder
	for b.Len() < chars {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		t := templates[r.intn(len(templates))]
		for i := 0; i < len(t); i++ {
			c := t[i]
			if c == '%' && i+1 < len(t) {
				i++
				src := ord
				switch t[i] {
				case 'a':
					src = adj
				case 'n':
					src = noun
				case 'v':
					src = verb
				}
				b.WriteString(src[r.intn(len(src))])
			} else {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}
