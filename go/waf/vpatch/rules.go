// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vpatch

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Limites e faixa das regras de patch virtual (BK-EX55, BK-EX57).
const (
	MaxRules     = 50
	MaxRuleBytes = 4096
	RuleIDMin    = 9500000
	RuleIDMax    = 9599999
)

// O analisador léxico abaixo não é o parser do Coraza: aceita um subconjunto pequeno da SecLang, suficiente para
// aplicar a allowlist, e recusa todo o resto. O updater usa a mesma gramática e os
// motivos saem na mesma ordem nos dois lados (spec/suite/edge-vulnerability-response.md §6).
var (
	variablePart = regexp.MustCompile(`^[!&]?[A-Z][A-Z0-9_]*(:[A-Za-z0-9_.-]+)?$`)
	bareValue    = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
	actionName   = regexp.MustCompile(`^[A-Za-z]+$`)
	digits       = regexp.MustCompile(`^[0-9]{1,9}$`)
	transform    = regexp.MustCompile(`^[A-Za-z0-9]+$`)
	severityName = regexp.MustCompile(`^([0-7]|EMERGENCY|ALERT|CRITICAL|ERROR|WARNING|NOTICE|INFO|DEBUG)$`)
)

// Operadores permitidos: nenhum lê arquivo (@pmFromFile, @ipMatchFromFile, @inspectFile) nem rede (@rbl, @geoLookup).
var operators = set("rx", "pm", "streq", "strmatch", "contains", "containsWord", "beginsWith", "endsWith", "within",
	"eq", "ge", "gt", "le", "lt", "detectSQLi", "detectXSS", "validateByteRange", "validateUrlEncoding",
	"validateUtf8Encoding", "ipMatch")

// Ações permitidas: só apertam. Qualquer outra (allow, pass, skip, skipAfter, ctl, exec, setvar, setenv, drop,
// redirect, nolog, ...) recusa o pacote inteiro.
var actions = set("id", "phase", "t", "log", "msg", "tag", "severity", "chain", "capture", "logdata", "status",
	"deny", "block")

var (
	noValue        = set("log", "chain", "capture", "deny", "block")
	forbiddenChild = set("id", "phase", "deny", "block", "msg", "tag", "severity", "status")
	once           = set("id", "phase", "chain", "status", "severity")
)

func set(xs ...string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// CheckRules aplica a allowlist (só aperta) às regras do pacote, em ordem, e devolve os ids das regras que iniciam
// cada cadeia. A primeira falha decide o motivo.
func CheckRules(rules []string) ([]int, error) {
	if len(rules) == 0 {
		return nil, fail(Fields, "rules vazio")
	}
	if len(rules) > MaxRules {
		return nil, fail(TooManyRules, fmt.Sprintf("%d regras, máximo %d", len(rules), MaxRules))
	}
	var ids []int
	seen := map[int]bool{}
	inChain := false
	for i, r := range rules {
		id, chain, err := checkRule(r, inChain)
		if err != nil {
			err.(*Error).Detail = fmt.Sprintf("regra %d: %s", i, err.(*Error).Detail)
			return nil, err
		}
		if !inChain {
			if seen[id] {
				return nil, fail(DuplicateID, fmt.Sprintf("regra %d: id %d repetido", i, id))
			}
			seen[id] = true
			ids = append(ids, id)
		}
		inChain = chain
	}
	if inChain {
		return nil, fail(Chain, "a última regra termina em chain")
	}
	return ids, nil
}

// checkRule lê `SecRule VARIÁVEIS "OPERADOR" "AÇÕES"`. inChain diz que a regra continua a cadeia da anterior.
func checkRule(s string, inChain bool) (id int, chain bool, err error) {
	if len(s) > MaxRuleBytes {
		return 0, false, fail(RuleTooLarge, fmt.Sprintf("%d bytes, máximo %d", len(s), MaxRuleBytes))
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return 0, false, fail(RuleSyntax, "caractere fora de ASCII imprimível")
		}
	}
	sp := strings.IndexByte(s, ' ')
	name := s
	if sp >= 0 {
		name = s[:sp]
	}
	if name == "" {
		return 0, false, fail(RuleSyntax, "diretiva vazia")
	}
	if name != "SecRule" {
		return 0, false, fail(ForbiddenDirective, "só SecRule")
	}
	if sp < 0 {
		return 0, false, fail(RuleSyntax, "SecRule sem variáveis")
	}
	rest := skipSpaces(s[sp:])
	end := strings.IndexByte(rest, ' ')
	if end < 0 {
		return 0, false, fail(RuleSyntax, "SecRule sem operador")
	}
	vars := rest[:end]
	for _, v := range strings.Split(vars, "|") {
		if !variablePart.MatchString(v) {
			return 0, false, fail(RuleSyntax, "variável fora da gramática")
		}
	}
	op, rest, ok := quoted(skipSpaces(rest[end:]))
	if !ok {
		return 0, false, fail(RuleSyntax, "operador sem aspas")
	}
	if rest == "" || rest[0] != ' ' {
		return 0, false, fail(RuleSyntax, "SecRule sem ações")
	}
	acts, rest, ok := quoted(skipSpaces(rest))
	if !ok || rest != "" {
		return 0, false, fail(RuleSyntax, "ações sem aspas ou texto depois delas")
	}
	if err := checkOperator(op); err != nil {
		return 0, false, err
	}
	return checkActions(acts, inChain)
}

func skipSpaces(s string) string { return strings.TrimLeft(s, " ") }

// quoted lê "..." sem aspas internas; o conteúdo não pode ser vazio nem terminar em barra (que o Coraza leria como
// aspas escapadas e moveria a fronteira entre operador e ações).
func quoted(s string) (content, rest string, ok bool) {
	if len(s) < 2 || s[0] != '"' {
		return "", "", false
	}
	j := strings.IndexByte(s[1:], '"')
	if j < 0 {
		return "", "", false
	}
	content = s[1 : 1+j]
	if content == "" || strings.HasSuffix(content, `\`) {
		return "", "", false
	}
	return content, s[2+j:], true
}

func checkOperator(op string) error {
	op = strings.TrimPrefix(op, "!")
	if !strings.HasPrefix(op, "@") {
		return nil // @rx implícito
	}
	name := op[1:]
	if i := strings.IndexByte(name, ' '); i >= 0 {
		name = name[:i]
	}
	if !operators[name] {
		return fail(ForbiddenOperator, "operador @"+safeName(name))
	}
	return nil
}

// splitActions separa por vírgula fora de apóstrofos; apóstrofo aberto no fim é erro.
func splitActions(s string) ([]string, bool) {
	var out []string
	in := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			in = !in
		case ',':
			if !in {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if in {
		return nil, false
	}
	return append(out, s[start:]), true
}

func checkActions(s string, inChain bool) (id int, chain bool, err error) {
	items, ok := splitActions(s)
	if !ok {
		return 0, false, fail(RuleSyntax, "apóstrofo sem par")
	}
	count := map[string]int{}
	disruptive := 0
	for i, item := range items {
		if i > 0 {
			item = skipSpaces(item)
		}
		name, val, hasVal := strings.Cut(item, ":")
		if !actionName.MatchString(name) {
			return 0, false, fail(RuleSyntax, "ação fora da gramática")
		}
		if !actions[name] {
			return 0, false, fail(ForbiddenAction, "ação "+safeName(name))
		}
		if inChain && forbiddenChild[name] {
			return 0, false, fail(Chain, "ação "+name+" numa regra encadeada")
		}
		count[name]++
		if once[name] && count[name] > 1 {
			return 0, false, fail(RuleSyntax, "ação "+name+" repetida")
		}
		if noValue[name] {
			if hasVal {
				return 0, false, fail(RuleSyntax, "ação "+name+" não leva valor")
			}
			switch name {
			case "deny", "block":
				disruptive++
			case "chain":
				chain = true
			}
			continue
		}
		v, ok := unquote(val)
		if !hasVal || !ok {
			return 0, false, fail(RuleSyntax, "valor da ação "+name)
		}
		switch name {
		case "id":
			n := -1
			if digits.MatchString(v) {
				n, _ = strconv.Atoi(v)
			}
			if n < RuleIDMin || n > RuleIDMax {
				return 0, false, fail(IDRange, fmt.Sprintf("id fora de %d..%d", RuleIDMin, RuleIDMax))
			}
			id = n
		case "phase":
			if v != "1" && v != "2" {
				return 0, false, fail(Phase, "só phase:1 ou phase:2")
			}
		case "status":
			if v != "403" {
				return 0, false, fail(Status, "só status:403")
			}
		case "t":
			if !transform.MatchString(v) {
				return 0, false, fail(RuleSyntax, "transformação fora da gramática")
			}
		case "severity":
			if !severityName.MatchString(v) {
				return 0, false, fail(RuleSyntax, "severidade fora da escala")
			}
		}
	}
	if inChain {
		return 0, chain, nil
	}
	if count["id"] == 0 {
		return 0, false, fail(IDRange, "regra sem id")
	}
	if count["phase"] == 0 {
		return 0, false, fail(Phase, "regra sem phase")
	}
	if disruptive != 1 {
		return 0, false, fail(Disruptive, "precisa de exatamente uma ação deny ou block")
	}
	return id, chain, nil
}

// unquote aceita 'texto' (sem apóstrofo dentro, sem barra no fim) ou um valor sem aspas de caracteres simples.
func unquote(v string) (string, bool) {
	if strings.HasPrefix(v, "'") {
		if len(v) < 2 || !strings.HasSuffix(v, "'") {
			return "", false
		}
		in := v[1 : len(v)-1]
		if in == "" || strings.Contains(in, "'") || strings.HasSuffix(in, `\`) {
			return "", false
		}
		return in, true
	}
	return v, bareValue.MatchString(v)
}

// safeName corta o nome que vai no detalhe do erro: só letras, até 32.
func safeName(s string) string {
	out := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return -1
	}, s)
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}
