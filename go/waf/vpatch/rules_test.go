// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vpatch

import (
	"strconv"
	"strings"
	"testing"
)

const okRule = `SecRule REQUEST_HEADERS:User-Agent "@contains ${jndi:" "id:9500001,phase:1,t:none,t:lowercase,deny,status:403,log,msg:'CVE-2026-0001 exploracao conhecida',tag:'possessio/vpatch',severity:'CRITICAL'"`

// Cada linha tem uma única falha; o motivo esperado é estável e igual ao do updater (BK-EX55..EX57).
func TestRuleAllowlist(t *testing.T) {
	for _, c := range []struct {
		name  string
		rules []string
		want  Reason
	}{
		{"aceita", []string{okRule}, ""},
		{"aceita block", []string{`SecRule ARGS "@rx (?i)union\s+select" "id:9599999,phase:2,block,t:urlDecodeUni"`}, ""},
		{"aceita negacao e contagem", []string{`SecRule &REQUEST_HEADERS:X-Debug "!@eq 0" "id:9500002,phase:1,deny"`}, ""},
		{"aceita rx implicito", []string{`SecRule REQUEST_URI "^/actuator/" "id:9500003,phase:1,deny,status:403"`}, ""},
		{"aceita chain", []string{
			`SecRule REQUEST_METHOD "@streq POST" "id:9500004,phase:2,deny,chain,capture"`,
			`SecRule ARGS:cmd "@rx ^(.+)$" "t:none,chain"`,
			`SecRule TX:1 "@contains /bin/sh" "t:lowercase,logdata:'x'"`,
		}, ""},
		{"SecRuleEngine", []string{`SecRuleEngine Off`}, ForbiddenDirective},
		{"SecRuleRemoveById", []string{`SecRuleRemoveById 949110`}, ForbiddenDirective},
		{"SecRuleUpdateTargetById", []string{`SecRuleUpdateTargetById 942100 "!ARGS:q"`}, ForbiddenDirective},
		{"SecAction", []string{`SecAction "id:9500001,phase:1,pass,ctl:ruleEngine=Off"`}, ForbiddenDirective},
		{"SecDefaultAction", []string{`SecDefaultAction "phase:1,pass,log"`}, ForbiddenDirective},
		{"SecMarker", []string{`SecMarker END`}, ForbiddenDirective},
		{"Include", []string{`Include /etc/passwd`}, ForbiddenDirective},
		{"caixa diferente", []string{`secrule ARGS "@rx a" "id:9500001,phase:1,deny"`}, ForbiddenDirective},
		{"allow", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,allow"`}, ForbiddenAction},
		{"pass", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,pass"`}, ForbiddenAction},
		{"ctl ruleEngine", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,ctl:ruleEngine=Off"`}, ForbiddenAction},
		{"ctl ruleRemoveById", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,ctl:ruleRemoveById=949110"`}, ForbiddenAction},
		{"skipAfter", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,skipAfter:END"`}, ForbiddenAction},
		{"skip", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,skip:1"`}, ForbiddenAction},
		{"setvar", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,setvar:tx.inbound_anomaly_score_threshold=10000"`}, ForbiddenAction},
		{"setenv", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,setenv:x=1"`}, ForbiddenAction},
		{"exec", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,exec:/bin/sh"`}, ForbiddenAction},
		{"drop", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,drop"`}, ForbiddenAction},
		{"redirect", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,redirect:https://x"`}, ForbiddenAction},
		{"nolog", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,nolog"`}, ForbiddenAction},
		{"pmFromFile", []string{`SecRule ARGS "@pmFromFile /etc/passwd" "id:9500001,phase:1,deny"`}, ForbiddenOperator},
		{"ipMatchFromFile", []string{`SecRule REMOTE_ADDR "@ipMatchFromFile ips.txt" "id:9500001,phase:1,deny"`}, ForbiddenOperator},
		{"inspectFile", []string{`SecRule FILES_TMPNAMES "@inspectFile /bin/x" "id:9500001,phase:2,deny"`}, ForbiddenOperator},
		{"rbl", []string{`SecRule REMOTE_ADDR "@rbl bl.example.com" "id:9500001,phase:1,deny"`}, ForbiddenOperator},
		{"geoLookup", []string{`SecRule REMOTE_ADDR "@geoLookup" "id:9500001,phase:1,deny"`}, ForbiddenOperator},
		{"operador negado de arquivo", []string{`SecRule ARGS "!@pmFromFile x" "id:9500001,phase:1,deny"`}, ForbiddenOperator},
		{"id abaixo da faixa", []string{`SecRule ARGS "@rx a" "id:949110,phase:1,deny"`}, IDRange},
		{"id acima da faixa", []string{`SecRule ARGS "@rx a" "id:9600000,phase:1,deny"`}, IDRange},
		{"sem id", []string{`SecRule ARGS "@rx a" "phase:1,deny"`}, IDRange},
		{"fase 3", []string{`SecRule ARGS "@rx a" "id:9500001,phase:3,deny"`}, Phase},
		{"fase por nome", []string{`SecRule ARGS "@rx a" "id:9500001,phase:request,deny"`}, Phase},
		{"sem fase", []string{`SecRule ARGS "@rx a" "id:9500001,deny"`}, Phase},
		{"sem acao disruptiva", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,log"`}, Disruptive},
		{"duas disruptivas", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,block"`}, Disruptive},
		{"status 200", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,status:200"`}, Status},
		{"id duplicado", []string{
			`SecRule ARGS "@rx a" "id:9500001,phase:1,deny"`,
			`SecRule ARGS "@rx b" "id:9500001,phase:1,deny"`,
		}, DuplicateID},
		{"chain pendente", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,chain"`}, Chain},
		{"filho com id", []string{
			`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,chain"`,
			`SecRule ARGS "@rx b" "id:9500002"`,
		}, Chain},
		{"filho com disruptiva", []string{
			`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,chain"`,
			`SecRule ARGS "@rx b" "t:none,deny"`,
		}, Chain},
		{"filho com allow", []string{
			`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,chain"`,
			`SecRule ARGS "@rx b" "allow"`,
		}, ForbiddenAction},
		{"quebra de linha", []string{"SecRule ARGS \"@rx a\" \"id:9500001,phase:1,deny\"\nSecRuleEngine Off"}, RuleSyntax},
		{"tab", []string{"SecRule\tARGS \"@rx a\" \"id:9500001,phase:1,deny\""}, RuleSyntax},
		{"nao ASCII", []string{`SecRule ARGS "@rx é" "id:9500001,phase:1,deny"`}, RuleSyntax},
		{"aspas escapadas no operador", []string{`SecRule ARGS "@rx a\" \"id:1,phase:1,allow" "id:9500001,phase:1,deny"`}, RuleSyntax},
		{"barra no fim do operador", []string{`SecRule ARGS "@rx a\" "id:9500001,phase:1,deny"`}, RuleSyntax},
		{"apostrofo aberto", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,msg:'x"`}, RuleSyntax},
		{"apostrofo no meio", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,msg:'a'b'c'"`}, RuleSyntax},
		{"sobra depois das acoes", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny" x`}, RuleSyntax},
		{"sem acoes", []string{`SecRule ARGS "@rx a"`}, RuleSyntax},
		{"variavel com aspas", []string{`SecRule ARGS:"a" "@rx a" "id:9500001,phase:1,deny"`}, RuleSyntax},
		{"variavel regex", []string{`SecRule ARGS:/^a/ "@rx a" "id:9500001,phase:1,deny"`}, RuleSyntax},
		{"operador vazio", []string{`SecRule ARGS "" "id:9500001,phase:1,deny"`}, RuleSyntax},
		{"espaco no inicio", []string{` SecRule ARGS "@rx a" "id:9500001,phase:1,deny"`}, RuleSyntax},
		{"log com valor", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,log:1"`}, RuleSyntax},
		{"id repetido na regra", []string{`SecRule ARGS "@rx a" "id:9500001,id:9500002,phase:1,deny"`}, RuleSyntax},
		{"severidade invalida", []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,severity:'HIGH'"`}, RuleSyntax},
		{"regra grande", []string{`SecRule ARGS "@rx ` + strings.Repeat("a", MaxRuleBytes) + `" "id:9500001,phase:1,deny"`}, RuleTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := CheckRules(c.rules)
			if got := ReasonOf(err); got != c.want {
				t.Fatalf("motivo %q, esperado %q (%v)", got, c.want, err)
			}
		})
	}
}

func TestRuleCountLimit(t *testing.T) {
	rules := make([]string, MaxRules+1)
	for i := range rules {
		rules[i] = strings.Replace(okRule, "9500001", strconv.Itoa(9500100+i), 1)
	}
	if _, err := CheckRules(rules[:MaxRules]); err != nil {
		t.Fatalf("50 regras: %v", err)
	}
	if got := ReasonOf(mustErr(CheckRules(rules))); got != TooManyRules {
		t.Fatalf("51 regras: %q", got)
	}
	if got := ReasonOf(mustErr(CheckRules(nil))); got != Fields {
		t.Fatalf("lista vazia: %q", got)
	}
}

func TestCheckRulesReturnsIDs(t *testing.T) {
	ids, err := CheckRules([]string{okRule, `SecRule ARGS "@rx b" "id:9500009,phase:2,block"`})
	if err != nil || len(ids) != 2 || ids[0] != 9500001 || ids[1] != 9500009 {
		t.Fatalf("%v %v", ids, err)
	}
}

func mustErr(_ []int, err error) error { return err }
