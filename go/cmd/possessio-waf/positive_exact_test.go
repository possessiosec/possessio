// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/waf"
	"possessiosec.com/possessio/go/waf/positive"
)

const oddFile = "/assets/public/images/uploads/my-rare-collectors-item!-[%CC%B2%CC%85$%CC%B2%CC%85(%CC%B2%CC%85-%CD%A1%C2%B0-%CD%9C%CA%96-%CD%A1%C2%B0%CC%B2%CC%85)%CC%B2%CC%85$%CC%B2%CC%85]-1572603645543.jpg"

// PMT-40: only an exact file teaches while flagged, and only when rule 933180 is the one rule that matched
// (BK-PM4, BK-PM50, ST-1423).
func TestRuleHitsTeach(t *testing.T) {
	odd, plain := positive.Shape{Exact: "0123456789abcdef"}, positive.Shape{}
	call, score := waf.Match{Rule: 933180, TxID: "r"}, waf.Match{Rule: 949110, TxID: "r"}
	for name, c := range map[string]struct {
		ms         []waf.Match
		odd, plain bool
	}{
		"no match":          {nil, true, true},
		"not refused":       {[]waf.Match{{Rule: 920350, TxID: "r"}}, true, true},
		"only the call":     {[]waf.Match{call, score}, true, false},
		"another rule too":  {[]waf.Match{call, {Rule: 942100, TxID: "r"}, score}, false, false},
		"a notice too":      {[]waf.Match{{Rule: 920350, TxID: "r"}, call, score}, false, false},
		"another rule":      {[]waf.Match{{Rule: 942100, TxID: "r"}, score}, false, false},
		"a local rule":      {[]waf.Match{call, {Rule: waf.RuleShortName, Disruptive: true, TxID: "r"}}, false, false},
		"only the score":    {[]waf.Match{score}, false, false},
		"another request's": {[]waf.Match{{Rule: 949110, TxID: "s"}}, true, true},
	} {
		h := ruleHits{}
		for _, m := range c.ms {
			h.add(m)
		}
		if h.teaches("r", odd) != c.odd || h.teaches("r", plain) != c.plain {
			t.Errorf("%s: exact %v, ordinary %v", name, h.teaches("r", odd), h.teaches("r", plain))
		}
	}
}

// PMT-40, PMT-41 (e2e): the file goes through the WAF in monitor while learning, through positive-learn as the timer
// runs it, and through the WAF in enforce with the model learned (BK-PM50, BK-WAF74, BK-WAF75, ST-1423).
func TestExactFileE2E(t *testing.T) {
	key := []byte(strings.Repeat("5a", 32))
	ex := positive.Extractor{Key: key, Limits: positive.DefaultLimits()}
	for _, c := range []struct {
		sources int
		addr    string
		known   bool
	}{
		{2, "198.51.100.%d", false},
		{3, "198.51.100.%d", true},
		{3, "2001:db8::%d", false}, // one /64
		{3, "2001:db8:0:%d::1", true},
	} {
		dir := t.TempDir()
		file := func(n string) string { return filepath.Join(dir, n) }
		sink := &lineSink{}
		monitor, err := waf.NewInspector(waf.Default(waf.ModeMonitor), sink)
		if err != nil {
			t.Fatal(err)
		}
		learning := monitor.WithPositive(&waf.Positive{Extractor: ex})
		var access strings.Builder
		answered := func(rid string, source int) {
			fmt.Fprintf(&access, `{"request_id":%q,"code":200,"flags":"-","upstream":"10.0.0.1:80","source":%q}`+"\n", rid, fmt.Sprintf(c.addr, source))
		}
		for i := range 10000 {
			rid := fmt.Sprintf("n%d", i)
			line, ok := positive.ShapeLine(rid, ex.Extract(positive.Request{Site: "app.example.com", Method: "GET", Path: "/assets/public/images/uploads/a.jpg"}))
			if !ok {
				t.Fatal("no shape line")
			}
			sink.Printf("%s", line)
			answered(rid, i%50)
		}
		for i := range c.sources {
			rid := fmt.Sprintf("o%d", i)
			if v := learning.Inspect(installReq(rid, "app.example.com", oddFile)); v.Block || !v.WouldBlock {
				t.Fatalf("monitor: %+v", v)
			}
			answered(rid, i)
		}
		for n, b := range map[string]string{"waf.log": strings.Join(sink.lines, "\n") + "\n", "access.log": access.String(), "key": string(key)} {
			if err := os.WriteFile(file(n), []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		positiveLearn([]string{"-waf-log", file("waf.log"), "-access-log", file("access.log"), "-model", file("model.json"), "-positive-key", file("key"), "-item-sources", "3"})
		raw, err := os.ReadFile(file("model.json"))
		if err != nil {
			t.Fatal(err)
		}
		m, err := positive.Parse(raw)
		if err != nil || m.HasExact() != c.known {
			t.Fatalf("%d sources: exact %v, want %v (%v)", c.sources, m != nil && m.HasExact(), c.known, err)
		}
		// The refusals logged before the model leave the count of the WAF once a model knows the file, and only then.
		like := installReq("like", "app.example.com", strings.Replace(oddFile, "543.jpg", "544.jpg", 1))
		sql := installReq("sql", "app.example.com", oddFile)
		sql.Headers = append(sql.Headers, [2]string{"cookie", "a=1' UNION SELECT password FROM users--"})
		learning.Inspect(like)
		learning.Inspect(sql)
		answered("like", 40)
		answered("sql", 41)
		for n, b := range map[string]string{"waf.log": strings.Join(sink.lines, "\n") + "\n", "access.log": access.String(), "bad.json": "{"} {
			if err := os.WriteFile(file(n), []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		all := c.sources + 2
		left := all
		if c.known {
			left = 2 // the other name and the request that SQL also flagged
		}
		for model, want := range map[string]int{"": all, file("model.json"): left, file("bad.json"): all, file("absent.json"): all} {
			w := waf.NewWindow()
			if err := addMatches(w, file("waf.log"), exactModel(model)); err != nil {
				t.Fatal(err)
			}
			w.SealMatches()
			if err := eachLine(file("access.log"), func(l string) {
				if a, ok := waf.ParseAccessLine(l); ok {
					w.AddAccess(a)
				}
			}); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			d := waf.Evaluate(waf.DefaultPolicy(), waf.State{Mode: waf.ModeMonitor, MonitorSince: now.Add(-time.Hour), RuleSet: waf.RuleSetVersion}, w, now)
			if int(d.FalsePositives) != want {
				t.Errorf("%d sources of %s, model %q: %v false refusals, want %d", c.sources, c.addr, filepath.Base(model), d.FalsePositives, want)
			}
		}
		enforce, err := waf.NewInspector(waf.Default(waf.ModeEnforce), &lineSink{})
		if err != nil {
			t.Fatal(err)
		}
		in := enforce.WithPositive(&waf.Positive{Extractor: ex, Model: m, Block: true})
		if v := in.Inspect(installReq("x", "app.example.com", oddFile)); v.Block == c.known {
			t.Errorf("%d sources: %+v", c.sources, v)
		}
		if v := in.Inspect(installReq("y", "app.example.com", strings.Replace(oddFile, "543.jpg", "544.jpg", 1))); !v.Block {
			t.Errorf("another name passed: %+v", v)
		}
	}
}
