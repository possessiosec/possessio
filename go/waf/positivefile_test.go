// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/waf/positive"
)

// oddFile is a real upload whose name has combining marks between `[`, `$`, `(`, `)`, `$` and `]`.
const (
	oddDir  = "/assets/public/images/uploads/"
	oddFile = oddDir + "my-rare-collectors-item!-[%CC%B2%CC%85$%CC%B2%CC%85(%CC%B2%CC%85-%CD%A1%C2%B0-%CD%9C%CA%96-%CD%A1%C2%B0%CC%B2%CC%85)%CC%B2%CC%85$%CC%B2%CC%85]-1572603645543.jpg"
)

func exactExtractor() positive.Extractor {
	return positive.Extractor{Key: []byte("0123456789abcdef0123456789abcdef"), Limits: positive.DefaultLimits()}
}

// exactModel knows an ordinary file of the directory and, by its exact path, oddFile, from three sources.
func exactModel(ex positive.Extractor) *positive.Model {
	per := make([]*positive.Model, 0, 3)
	for range 3 {
		m := positive.New()
		for _, p := range []string{oddDir + "a.jpg", oddFile} {
			m.Learn(ex.Extract(positive.Request{Site: "app.example", Method: "GET", Path: p, Headers: [][2]string{{"user-agent", "Mozilla/5.0"}}}))
		}
		per = append(per, m)
	}
	return positive.Corroborate(per, 3)
}

// said is what the log has about one request: the rules that matched, whether the WAF and whether the model would
// refuse it, and whether its shape was logged.
type said struct {
	rules       map[int]bool
	waf, model  bool
	shape, call bool
}

func saidOf(sink *logSink, tx string) said {
	s := said{rules: map[int]bool{}}
	for _, l := range strings.Split(sink.all(), "\n") {
		if m, ok := ParseWAFLine(l); ok && m.TxID == tx {
			s.rules[m.Rule] = true
			s.waf = s.waf || m.Blocking()
		}
		if id, ok := positive.ParseVerdictLine(l); ok && id == tx {
			s.model = true
		}
		if id, sh, ok := positive.ParseShapeLine(l); ok && id == tx {
			s.shape, s.call = true, sh.Exact != ""
		}
	}
	return s
}

// PMT-41: rule 933180 refuses a legitimate file whose name only looks like a call. It stops reading the path of that
// one file once a model knows it, and of nothing else (BK-WAF74, ST-1423).
func TestExactFileRule(t *testing.T) {
	ex := exactExtractor()
	base, sink := newInspector(t, ModeEnforce)
	m := exactModel(ex)

	if v := base.Inspect(posReq("e1", oddFile)); !v.Block || !saidOf(sink, "e1").rules[positive.RuleVariableCall] {
		t.Fatalf("without a model: %+v", v)
	}
	in := base.WithPositive(&Positive{Extractor: ex, Model: m, Block: true})
	for tx, i := range map[string]*Inspector{"e2": base.WithPositive(&Positive{Extractor: ex, Model: m}), "e3": in} {
		if v := i.Inspect(posReq(tx, oddFile)); v.Block || v.WouldBlock {
			t.Fatalf("%s: learned file: %+v %s", tx, v, sink.all())
		}
		if s := saidOf(sink, tx); s.waf || s.model || s.rules[positive.RuleVariableCall] {
			t.Errorf("%s: the learned file is still counted: %+v", tx, s)
		}
	}

	n := 0
	with := func(path string, extra ...[2]string) Request {
		n++
		r := posReq(fmt.Sprintf("v%d", n), path)
		r.Headers = append(r.Headers, extra...)
		return r
	}
	post, body, host := with(oddFile), with(oddFile), with(oddFile)
	post.Headers[0][1] = "POST"
	body.Body = []byte("a=1")
	host.Headers[2][1] = "other.example:8443"
	for name, r := range map[string]Request{
		"another number":        with(strings.Replace(oddFile, "543.jpg", "544.jpg", 1)),
		"another case":          with(strings.Replace(oddFile, "rare", "RARE", 1)),
		"another directory":     with(strings.Replace(oddFile, "/uploads/", "/other/", 1)),
		"no extension":          with(strings.TrimSuffix(oddFile, ".jpg")),
		"a script":              with(strings.Replace(oddFile, ".jpg", ".php", 1)),
		"SVG":                   with(strings.Replace(oddFile, ".jpg", ".svg", 1)),
		"another encoding":      with(strings.ReplaceAll(oddFile, "$", "%24")),
		"encoded twice":         with(strings.ReplaceAll(oddFile, "%", "%25")),
		"a backslash":           with(strings.Replace(oddFile, "/uploads/", "/uploads%5C", 1)),
		"dot segments":          with(strings.Replace(oddFile, "/uploads/", "/x/%2e%2e/uploads/", 1)),
		"a final dot":           with(oddFile + "."),
		"a null byte":           with(oddFile + "%00.jpg"),
		"an ASCII variable":     with(oddDir + "item-$x(id).jpg"),
		"the same, no image":    with(oddDir + "item-$x(id)"),
		"a superglobal":         with(oddDir + "$_GET(id).jpg"),
		"a call in the query":   with(oddFile + "?a=$x(id)"),
		"an empty query":        with(oddFile + "?"),
		"a call in a cookie":    with(oddFile, [2]string{"cookie", "a=$x(id)"}),
		"SQL in a cookie":       with(oddFile, [2]string{"cookie", "a=1' UNION SELECT password FROM users--"}),
		"an unknown header":     with(oddFile, [2]string{"x-new", "1"}),
		"POST":                  post,
		"a body":                body,
		"another site":          host,
		"the start of the name": with(oddDir + "my-rare-collectors-item!-[%CC%B2%CC%85$%CC%B2%CC%85(%CC%B2%CC%85-.jpg"),
	} {
		if v := in.Inspect(r); !v.Block {
			t.Errorf("%s: passed: %+v", name, v)
		}
	}
	// The cookie is still read by rule 933180 itself, not only by the model.
	in.Inspect(func() Request {
		r := posReq("cookie", oddFile)
		r.Headers = append(r.Headers, [2]string{"cookie", "a=$x(id)"})
		return r
	}())
	if !saidOf(sink, "cookie").rules[positive.RuleVariableCall] {
		t.Error("rule 933180 stopped reading the cookies")
	}

	// Another key, as after losing it: no hash matches, so the file is refused again.
	other := ex
	other.Key = []byte("ffffffffffffffffffffffffffffffff")
	if v := base.WithPositive(&Positive{Extractor: other, Model: m}).Inspect(posReq("key", oddFile)); !v.Block {
		t.Errorf("another key: %+v", v)
	}
	if base.exact != nil || in.WithPositive(&Positive{Extractor: ex, Model: posModel(t, ex)}).exact != nil || in.WithPositive(nil).exact != nil {
		t.Error("the exception outlived the model that has the file")
	}
}

// PMT-41: a HEAD of the file passes when HEAD was learned for it, as with any other file; learned by GET only, it does
// not (BK-WAF74).
func TestExactFileHead(t *testing.T) {
	ex := exactExtractor()
	base, sink := newInspector(t, ModeEnforce)
	per := make([]*positive.Model, 0, 3)
	for range 3 {
		m := positive.New()
		for _, method := range []string{"GET", "HEAD"} {
			for _, p := range []string{oddDir + "a.jpg", oddFile} {
				m.Learn(ex.Extract(positive.Request{Site: "app.example", Method: method, Path: p, Headers: [][2]string{{"user-agent", "Mozilla/5.0"}}}))
			}
		}
		per = append(per, m)
	}
	head := func(tx, path string) Request {
		r := posReq(tx, path)
		r.Headers[0][1] = "HEAD"
		return r
	}
	both := base.WithPositive(&Positive{Extractor: ex, Model: positive.Corroborate(per, 3), Block: true})
	if v := both.Inspect(head("h1", oddFile)); v.Block || v.WouldBlock {
		t.Errorf("HEAD of the learned file: %+v %s", v, sink.all())
	}
	if v := both.Inspect(head("h2", strings.Replace(oddFile, "543.jpg", "544.jpg", 1))); !v.Block {
		t.Errorf("HEAD of another file passed: %+v", v)
	}
	get := base.WithPositive(&Positive{Extractor: ex, Model: exactModel(ex), Block: true})
	if v := get.Inspect(head("h3", oddFile)); !v.Block {
		t.Errorf("HEAD passed with only GET learned: %+v", v)
	}
}

// PMT-41: while both observe, the WAF and the model count the same requests: neither counts the learned file, and both
// count one that only looks like it (BK-WAF31, BK-WAF74).
func TestExactFileCountsAlike(t *testing.T) {
	ex := exactExtractor()
	monitor, sink := newInspector(t, ModeMonitor)
	in := monitor.WithPositive(&Positive{Extractor: ex, Model: exactModel(ex)})
	for tx, c := range map[string]struct {
		path  string
		would bool
	}{
		"file":  {oddFile, false},
		"plain": {oddDir + "a.jpg", false},
		"like":  {strings.Replace(oddFile, "543.jpg", "544.jpg", 1), true},
		"call":  {oddDir + "item-$x(id).jpg", true},
	} {
		if v := in.Inspect(posReq(tx, c.path)); v.Block {
			t.Errorf("%s: refused while observing: %+v", tx, v)
		}
		if s := saidOf(sink, tx); s.waf != c.would || s.model != c.would {
			t.Errorf("%s: WAF %v, model %v, want %v", tx, s.waf, s.model, c.would)
		}
	}
}

// PMT-40: rule 933180 matching a cookie too, next to the path, keeps the shape out of the log: the line of a match does
// not say where it was, so nothing else could tell the learner (BK-PM50).
func TestExactFileCallElsewhere(t *testing.T) {
	monitor, sink := newInspector(t, ModeMonitor)
	in := monitor.WithPositive(&Positive{Extractor: exactExtractor()})
	in.Inspect(posReq("alone", oddFile))
	if s := saidOf(sink, "alone"); !s.shape || !s.call || !s.rules[positive.RuleVariableCall] {
		t.Errorf("the file alone does not teach: %+v", s)
	}
	r := posReq("both", oddFile)
	r.Headers = append(r.Headers, [2]string{"cookie", "a=$x(id)"})
	in.Inspect(r)
	if s := saidOf(sink, "both"); s.shape || !s.rules[positive.RuleVariableCall] {
		t.Errorf("a call in a cookie teaches: %+v", s)
	}
}

// PMT-41: rule 933180 is not turned off or narrowed in the main rule set (BK-WAF74).
func TestExactFileKeepsRule(t *testing.T) {
	ds, err := Default(ModeMonitor).Directives()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(ds, "\n"), "933180") {
		t.Error("the exception is in the main rule set")
	}
}

// PMT-41: what one host learned is not known on another, even when the model of the other host would let the name pass:
// rule 933180 keeps reading the path there (BK-WAF74, ST-1423).
func TestExactFileRuleOtherHost(t *testing.T) {
	ex := exactExtractor()
	base, sink := newInspector(t, ModeEnforce)
	const closed, open = "closed.example", "open.example"
	learn := func(m *positive.Model, site, path string) {
		m.Learn(ex.Extract(positive.Request{Site: site, Method: "GET", Path: path, Headers: [][2]string{{"user-agent", "Mozilla/5.0"}}}))
	}
	per := make([]*positive.Model, 0, 3)
	for range 3 {
		m := positive.New()
		learn(m, "app.example", oddDir+"a.jpg")
		learn(m, "app.example", oddFile)
		learn(m, closed, oddDir+"a.jpg")
		// An ordinary name with the same characters (a letter after each `$`): it opens them all on this host.
		learn(m, open, strings.ReplaceAll(oddFile, "$", "$x"))
		per = append(per, m)
	}
	m := positive.Corroborate(per, 3)
	shape := func(site string) positive.Shape {
		return ex.Extract(positive.Request{Site: site, Method: "GET", Path: oddFile, Headers: [][2]string{{"user-agent", "Mozilla/5.0"}}})
	}
	if !m.KnowsExact(shape("app.example")) || len(m.Judge(shape(closed))) == 0 || len(m.Judge(shape(open))) != 0 {
		t.Fatal("the model is not the one this test needs")
	}
	in := base.WithPositive(&Positive{Extractor: ex, Model: m, Block: true})
	if v := in.Inspect(posReq("home", oddFile)); v.Block {
		t.Fatalf("refused on the host that learned it: %+v", v)
	}
	for i := range 64 { // many times: a wrong site picked from the map would only show up in some
		for _, site := range []string{closed, open} {
			if m.KnowsExact(shape(site)) {
				t.Fatalf("%s: known on a host that did not learn it", site)
			}
			tx := fmt.Sprintf("%s-%d", site, i)
			r := posReq(tx, oddFile)
			r.Headers[2][1] = site + ":8443"
			if v := in.Inspect(r); !v.Block || !saidOf(sink, tx).rules[positive.RuleVariableCall] {
				t.Fatalf("%s: rule 933180 stopped reading the path: %+v", site, v)
			}
		}
	}
}

// PMT-41: a known file in a request the model would not let pass goes through the whole rule set. The rule itself has to
// match, not only the model refuse, so it holds while the model observes too (BK-WAF74, ST-1423).
func TestExactFileRuleUnknownRest(t *testing.T) {
	ex := exactExtractor()
	m := exactModel(ex)
	for _, mode := range []Mode{ModeEnforce, ModeMonitor} {
		base, sink := newInspector(t, mode)
		for _, block := range []bool{false, true} {
			in := base.WithPositive(&Positive{Extractor: ex, Model: m, Block: block})
			tx := fmt.Sprintf("known-%t", block)
			in.Inspect(posReq(tx, oddFile))
			if s := saidOf(sink, tx); s.waf || s.rules[positive.RuleVariableCall] {
				t.Errorf("%s, %s: the file alone: %+v", mode, tx, s)
			}
			tx = fmt.Sprintf("header-%t", block)
			r := posReq(tx, oddFile)
			r.Headers = append(r.Headers, [2]string{"x-new", "1"})
			v := in.Inspect(r)
			if s := saidOf(sink, tx); !s.waf || !s.rules[positive.RuleVariableCall] {
				t.Errorf("%s, %s: rule 933180 stopped reading the path: %+v %+v", mode, tx, v, s)
			}
			if mode == ModeEnforce && !v.Block {
				t.Errorf("%s: passed: %+v", tx, v)
			}
		}
	}
}

// PMT-41: RuleSetVersion names these directives, the one of the exact files included. A change in them without a new
// version would keep the time a monitor observed under other rules (BK-WAF36, BK-WAF74). When this fails: raise the last
// part of RuleSetVersion, then put the new version and the new sum here.
func TestExactFileRuleSetVersion(t *testing.T) {
	const (
		version = "possessio-8"
		sum     = "44cd6f2256c45c02fe8b7fa47dd4685839d68b28961cf00a8512778262815948"
	)
	c := Default(ModeEnforce)
	c.AllowedMethods = RESTMethods
	ds, err := c.Directives()
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(append(ds, exactDirective()), "\n")))); got != sum {
		t.Errorf("the directives changed: sum %s, want %s of %s", got, sum, version)
	}
	engines, local, ok := strings.Cut(RuleSetVersion, "+possessio-")
	if !ok || "possessio-"+local != version {
		t.Fatalf("RuleSetVersion %q does not end in %s", RuleSetVersion, version)
	}
	now := time.Now()
	before := State{Mode: ModeMonitor, MonitorSince: now.Add(-96 * time.Hour), RuleSet: engines + "+possessio-7"}
	if d := Evaluate(DefaultPolicy(), before, NewWindow(), now); d.Action != ActionRestart || d.Reason != ReasonRuleSetChanged {
		t.Errorf("a monitor of the rules before the exception goes on: %+v", d)
	}
}
