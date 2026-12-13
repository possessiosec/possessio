// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"strings"
	"testing"
)

// Range com mais de uma faixa e nome curto 8.3 no caminho são recusados em enforce (BK-WAF40, BK-WAF41, ST-720,
// ST-721): são as duas metades do pedido que faz um servidor de arquivos estáticos ler além do buffer e vazar a
// configuração.
func TestEnforceRefusesMultiRangeAndShortNames(t *testing.T) {
	in, sink := newInspector(t, ModeEnforce)
	for name, c := range map[string]struct {
		r    Request
		rule int
	}{
		"two ranges":                  {get("/static/app.js", [2]string{"range", "bytes=4096-,10-"}), RuleMultiRange},
		"two ranges with spaces":      {get("/static/app.js", [2]string{"range", "bytes = 0-1 , 5-9"}), RuleMultiRange},
		"two ranges upper case":       {get("/static/app.js", [2]string{"range", "BYTES=0-1,5-9"}), RuleMultiRange},
		"suffix and offset":           {get("/static/app.js", [2]string{"range", "bytes=-5,0-1"}), RuleMultiRange},
		"two range headers":           {get("/static/app.js", [2]string{"range", "bytes=0-1"}, [2]string{"range", "bytes=5-9"}), RuleRangeHeaders},
		"legacy request-range":        {get("/static/app.js", [2]string{"request-range", "bytes=0-1,5-9"}), RuleMultiRange},
		"short name":                  {get("/WEB~1.CON"), RuleShortName},
		"short name lower case":       {get("/web~1.con"), RuleShortName},
		"short name in directory":     {get("/PROGRA~1/app/x.aspx"), RuleShortName},
		"short name, tilde %7e":       {get("/WEB%7E1.CON"), RuleShortName},
		"short name, tilde %7e lower": {get("/WEB%7e1.CON"), RuleShortName},
		"short name, double encoded":  {get("/WEB%257E1.CON"), RuleShortName},
		"short name, digit encoded":   {get("/WEB~%31.CON"), RuleShortName},
		"short name, %u encoded":      {get("/WEB%u007E1.CON"), RuleShortName},
		"short name, wildcard probe":  {get("/a*~1*/.aspx"), RuleShortName},
	} {
		v := in.Inspect(c.r)
		if !v.Block || v.Status != 403 || v.Rule != c.rule {
			t.Errorf("%s: got %+v, want a 403 from rule %d", name, v, c.rule)
		}
	}
	for _, l := range sink.lines {
		if strings.Contains(l, "bytes") || strings.Contains(l, "4096") {
			t.Fatalf("the log line carries the Range value: %s", l)
		}
	}
}

func TestEnforceKeepsSingleRangesAndTildes(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	for name, r := range map[string]Request{
		"one range":             get("/static/app.js", [2]string{"range", "bytes=0-1023"}),
		"open range":            get("/static/video.mp4", [2]string{"range", "bytes=1048576-"}),
		"suffix range":          get("/static/video.mp4", [2]string{"range", "bytes=-500"}),
		"if-range":              get("/static/app.js", [2]string{"range", "bytes=0-99"}, [2]string{"if-range", `"etag-1"`}),
		"user directory":        get("/~ana/index.html"),
		"tilde inside a name":   get("/docs/a~b.txt"),
		"tilde at the end":      get("/docs/backup~"),
		"tilde, digit in query": get("/search?q=a~1"),
	} {
		if v := in.Inspect(r); v.Block || v.WouldBlock {
			t.Errorf("%s refused: %+v", name, v)
		}
	}
}

// Em monitor as duas regras só registram: nada é bloqueado, o veredito diz o que o enforce faria e a linha conta
// como recusa na prontidão.
func TestMonitorOnlyLogsMultiRangeAndShortNames(t *testing.T) {
	in, sink := newInspector(t, ModeMonitor)
	for name, c := range map[string]struct {
		r    Request
		rule int
	}{
		"two ranges": {get("/static/app.js", [2]string{"range", "bytes=4096-,10-"}), RuleMultiRange},
		"short name": {get("/WEB~1.CON"), RuleShortName},
	} {
		sink.lines = nil
		v := in.Inspect(c.r)
		if v.Block || !v.WouldBlock {
			t.Errorf("%s: got %+v, want a would-block only", name, v)
		}
		var hit bool
		for _, l := range sink.lines {
			m, ok := ParseWAFLine(l)
			if ok && m.Rule == c.rule && m.Blocking() {
				hit = true
			}
		}
		if !hit {
			t.Errorf("%s: no blocking line for rule %d in %q", name, c.rule, sink.all())
		}
	}
}
