// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/waf"
	"possessiosec.com/possessio/go/waf/positive"
)

// positiveFlagsInCompose are the options compose.positive.yaml adds to the entrypoint of the WAF in production.
var positiveFlagsInCompose = []string{
	"-positive-key", "/etc/possessio/positive-key",
	"-positive-model", "/etc/possessio/positive/model.json",
	"-positive-state", "/etc/possessio/positive/state.json",
	"-positive-shapes=${POSSESSIO_POSITIVE_SHAPES:-false}",
}

// wafLines returns the lines of the waf service of a compose file, without comments.
func wafLines(t *testing.T, name string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", "..", "deploy", "hardening", "compose", name)))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	in := false
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case l == "  waf:":
			in = true
		case in && (strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") || l != "" && l[0] != ' ' && l[0] != '#'):
			in = false
		case in && !strings.HasPrefix(strings.TrimSpace(l), "#"):
			out = append(out, strings.TrimSpace(l))
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s: no waf service", name)
	}
	return out
}

func wafList(t *testing.T, name, key string) []string {
	t.Helper()
	for _, l := range wafLines(t, name) {
		if v, ok := strings.CutPrefix(l, key+": "); ok {
			var list []string
			if err := json.Unmarshal([]byte(v), &list); err != nil {
				t.Fatalf("%s: %s: %v", name, key, err)
			}
			return list
		}
	}
	t.Fatalf("%s: waf without %s", name, key)
	return nil
}

// BK-PM30, BK-PM34, PMT-22: the -positive-* options reach the WAF only through compose.positive.yaml, which start.sh adds
// only with POSSESSIO_POSITIVE=learn or observe. Its entrypoint is the production one plus the four options (the last,
// -positive-shapes, takes the value start.sh exports: true only with learn), and the
// security options are the production ones; the key comes as a file secret under /etc/possessio (which the AppArmor
// profile of the WAF reads) and the model folder read-only.
func TestPositiveComposeOverlay(t *testing.T) {
	prod := wafList(t, "compose.production.yaml", "entrypoint")
	for _, a := range prod {
		if strings.HasPrefix(a, "-positive") {
			t.Fatalf("compose.production.yaml passes %s to the WAF: the model would be on by default", a)
		}
	}
	over := wafList(t, "compose.positive.yaml", "entrypoint")
	if want := append(append([]string{}, prod...), positiveFlagsInCompose...); !reflect.DeepEqual(over, want) {
		t.Errorf("compose.positive.yaml entrypoint\n got %q\nwant %q", over, want)
	}
	if p, o := wafList(t, "compose.production.yaml", "security_opt"), wafList(t, "compose.positive.yaml", "security_opt"); !reflect.DeepEqual(p, o) {
		t.Errorf("security_opt of the overlay %q, production %q", o, p)
	}
	lines := strings.Join(wafLines(t, "compose.positive.yaml"), "\n")
	for _, want := range []string{
		"- { source: positive-key, target: /etc/possessio/positive-key }",
		"- ${POSSESSIO_DATA_DIR:-/srv/possessio}/positive:/etc/possessio/positive:ro",
	} {
		if !strings.Contains(lines, want) {
			t.Errorf("compose.positive.yaml waf without %q", want)
		}
	}
	// No other compose file of the package names the model or its key.
	ents, err := os.ReadDir(filepath.Join("..", "..", "..", "deploy", "hardening", "compose"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() == "compose.positive.yaml" || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "hardening", "compose", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "-positive-") || strings.Contains(string(b), "positive-key") {
			t.Errorf("%s names the positive model", e.Name())
		}
	}
}

// BK-PM34, PMT-26: -positive-shapes as the WAF receives it from compose.positive.yaml. start.sh exports
// POSSESSIO_POSITIVE_SHAPES=true with learn and false with observe; Compose without start.sh leaves the default, false.
// Each value is interpolated as Compose does and parsed by serve's own flag set.
func TestPositiveShapesSwitch(t *testing.T) {
	var entry string
	for _, a := range wafList(t, "compose.positive.yaml", "entrypoint") {
		if strings.HasPrefix(a, "-positive-shapes") {
			entry = a
		}
	}
	const tmpl = "-positive-shapes=${POSSESSIO_POSITIVE_SHAPES:-false}"
	if entry != tmpl {
		t.Fatalf("compose.positive.yaml: -positive-shapes entry %q, want %q", entry, tmpl)
	}
	for _, c := range []struct {
		name, env string
		set, want bool
	}{
		{"learn", "true", true, true},
		{"observe", "false", true, false},
		{"compose without start.sh", "", false, false},
	} {
		v := "false" // ${VAR:-false}: unset or empty gives the default
		if c.set && c.env != "" {
			v = c.env
		}
		arg := strings.Replace(entry, "${POSSESSIO_POSITIVE_SHAPES:-false}", v, 1)
		var f positiveFlags
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		f.register(fs)
		if err := fs.Parse([]string{"-positive-key", "/k", arg}); err != nil {
			t.Fatalf("%s: %q: %v", c.name, arg, err)
		}
		if f.shapes != c.want {
			t.Errorf("%s: %q gives shapes=%t, want %t", c.name, arg, f.shapes, c.want)
		}
	}
}

type lineSink struct {
	mu    sync.Mutex
	lines []string
}

func (s *lineSink) Printf(f string, a ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, fmt.Sprintf(f, a...))
}

func (s *lineSink) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.lines
	s.lines = nil
	return l
}

func installReq(rid, site, path string) waf.Request {
	return waf.Request{Source: "198.51.100.1", Headers: [][2]string{{":method", "GET"}, {":path", path}, {":authority", site + ":8443"},
		{"x-request-id", rid}, {"user-agent", "Mozilla/5.0"}}}
}

// BK-PM29..PM31, PMT-23 (e2e): the installation path end to end with the real inspector. The WAF learns (no model file),
// the shapes go through the log line format to the corroborated learner, the model and the key are files as the
// installation writes them, and every state positive-promote.sh writes before a promotion (restart, and an enforce
// without 72 h of observation) is loaded by serve's own path. In observe the model adds no refusal at all: every
// request gets the verdict the WAF gives without the model, and the unknown ones are only logged as would-refuse.
func TestPositiveObserveNoNewRefusalE2E(t *testing.T) {
	dir := t.TempDir()
	key := []byte(strings.Repeat("5a", 32)) // a 64-hex key, as service-setup.sh writes it
	keyFile, modelFile, stateFile := filepath.Join(dir, "positive-key"), filepath.Join(dir, "model.json"), filepath.Join(dir, "state.json")
	if err := os.WriteFile(keyFile, key, 0o400); err != nil {
		t.Fatal(err)
	}
	sink := &lineSink{}
	base, err := waf.NewInspector(waf.Default(waf.ModeEnforce), sink)
	if err != nil {
		t.Fatal(err)
	}
	f := positiveFlags{key: keyFile, model: modelFile, state: stateFile}
	k, err := readPositiveKey(f.key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	// Learning: no model file, the WAF only logs shapes.
	learning, _, _, err := loadPositive(f, k, 65536, now)
	if err != nil || learning.Model != nil || learning.Block {
		t.Fatalf("learning: %+v %v", learning, err)
	}
	in := base.WithPositive(learning)
	paths := []string{"/", "/busca?q=mesa", "/busca?q=cadeira+azul", "/produto/123", "/produto/98765"}
	l := positive.NewSourceLearner()
	n := 0
	for src := 0; src < 25; src++ { // 4 % each: below the 5 % share per source
		for i := 0; i < 48; i++ {
			rid := fmt.Sprintf("r%d-%d", src, i)
			if v := in.Inspect(installReq(rid, "app.example.com", paths[i%len(paths)])); v.Block {
				t.Fatalf("learning refused %s: %+v", rid, v)
			}
			for _, line := range sink.take() {
				if strings.Contains(line, "would-refuse") || strings.Contains(line, "positive=refused") {
					t.Fatalf("learning judged: %s", line)
				}
				if tx, s, ok := positive.ParseShapeLine(line); ok && tx == rid {
					l.Add(s, fmt.Sprintf("198.51.100.%d", src))
					n++
				}
			}
		}
	}
	if n != 1200 {
		t.Fatalf("%d shape lines, want 1200", n)
	}
	pol := positive.DefaultPolicy()
	pol.MinLearnedRequests, pol.MinLearnedSources = 1000, 10 // the floors; the volume of this test, not the product's
	m, err := l.Finish(pol, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.KeyID = positive.KeyID(k)
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(modelFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	fp := positive.Fingerprint(raw)

	reqs := []waf.Request{
		installReq("k1", "app.example.com", "/busca?q=mesa"),
		installReq("u1", "app.example.com", "/admin"),
		installReq("u2", "app.example.com", "/busca?q=mesa&debug=1"),
		installReq("u3", "outro.example.com", "/"),
		installReq("u4", "app.example.com", "/produto/123?cor=azul"),
		installReq("a1", "app.example.com", "/busca?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
	}
	want := make([]bool, len(reqs))
	for i, r := range reqs {
		want[i] = base.Inspect(r).Block
	}
	_ = sink.take()
	if !want[5] || want[1] {
		t.Fatalf("baseline: %v", want)
	}
	// The states positive-promote.sh writes: a fresh model (restart), and enforce right after it (BK-PM8 holds it).
	for _, st := range []string{
		`{"mode":"observe","model":"","observe_since":"","hold_until":""}`,
		fmt.Sprintf(`{"mode":"observe","model":"%s","observe_since":"%s","hold_until":""}`, fp, now.Format(time.RFC3339)),
		fmt.Sprintf(`{"mode":"observe","model":"%s","observe_since":"%s","hold_until":"%s"}`, fp, now.Add(-100*time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339)),
		fmt.Sprintf(`{"mode":"enforce","model":"%s","observe_since":"%s","hold_until":""}`, fp, now.Add(-time.Hour).Format(time.RFC3339)),
	} {
		if err := os.WriteFile(stateFile, []byte(st+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		p, _, _, err := loadPositive(f, k, 65536, now)
		if err != nil || p.Model == nil || p.Block {
			t.Fatalf("%s: block=%v err=%v", st, p != nil && p.Block, err)
		}
		obs := base.WithPositive(p)
		for i, r := range reqs {
			if v := obs.Inspect(r); v.Block != want[i] || v.Rule == waf.RulePositive {
				t.Errorf("%s: request %d: %+v, without the model block=%t", st, i, v, want[i])
			}
		}
		log := strings.Join(sink.take(), "\n")
		for _, tx := range []string{"u1", "u2", "u3", "u4"} {
			if !strings.Contains(log, `positive=would-refuse tx="`+tx+`"`) {
				t.Errorf("%s: %s not logged as would-refuse:\n%s", st, tx, log)
			}
		}
		if strings.Contains(log, `would-refuse tx="k1"`) || strings.Contains(log, "positive=refused") {
			t.Errorf("%s: known request judged or a refusal logged:\n%s", st, log)
		}
	}
}

// BK-PM34, PMT-26 (e2e, regression): in learn the WAF keeps logging shapes after the first model file appears, so the
// next positive-learn round sees the new traffic and can produce another model. Before the fix, compose.positive.yaml did
// not pass -positive-shapes: as soon as the timer wrote the first model.json (re-read every 10 s) the shapes stopped and
// every later round learned the same model ("learned the same model" in positive-promote.sh), frozen on the first one.
func TestPositiveLearnKeepsShapesE2E(t *testing.T) {
	dir := t.TempDir()
	key := []byte(strings.Repeat("6b", 32))
	keyFile, modelFile, stateFile := filepath.Join(dir, "positive-key"), filepath.Join(dir, "model.json"), filepath.Join(dir, "state.json")
	if err := os.WriteFile(keyFile, key, 0o400); err != nil {
		t.Fatal(err)
	}
	sink := &lineSink{}
	base, err := waf.NewInspector(waf.Default(waf.ModeEnforce), sink)
	if err != nil {
		t.Fatal(err)
	}
	k, err := readPositiveKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	pol := positive.DefaultPolicy()
	pol.MinLearnedRequests, pol.MinLearnedSources = 1000, 10 // the floors; the volume of this test, not the product's

	// The journal positive-promote.sh hands to positive-learn: every shape line the WAF wrote since learning began.
	type shapeAt struct {
		s   positive.Shape
		src string
	}
	var journal []shapeAt
	traffic := func(in *waf.Inspector, round string, paths []string) int {
		n := 0
		for src := 0; src < 25; src++ {
			for i := 0; i < 48; i++ {
				rid := fmt.Sprintf("%s-%d-%d", round, src, i)
				if v := in.Inspect(installReq(rid, "app.example.com", paths[i%len(paths)])); v.Block {
					t.Fatalf("%s refused: %+v", rid, v)
				}
				for _, line := range sink.take() {
					if tx, s, ok := positive.ParseShapeLine(line); ok && tx == rid {
						journal = append(journal, shapeAt{s, fmt.Sprintf("198.51.100.%d", src)})
						n++
					}
				}
			}
		}
		return n
	}
	learn := func() ([]byte, *positive.Model) {
		l := positive.NewSourceLearner()
		for _, j := range journal {
			l.Add(j.s, j.src)
		}
		m, err := l.Finish(pol, nil)
		if err != nil {
			t.Fatal(err)
		}
		m.KeyID = positive.KeyID(k)
		raw, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return raw, m
	}

	// Round 1: no model file, shapes logged with or without the flag; the timer writes the first model.
	for _, shapes := range []bool{false, true} {
		p, _, _, err := loadPositive(positiveFlags{key: keyFile, model: modelFile, state: stateFile, shapes: shapes}, k, 65536, now)
		if err != nil || p.Model != nil {
			t.Fatalf("learning (shapes=%t): %+v %v", shapes, p, err)
		}
	}
	learnFlags := positiveFlags{key: keyFile, model: modelFile, state: stateFile, shapes: true} // POSSESSIO_POSITIVE=learn
	p, _, _, err := loadPositive(learnFlags, k, 65536, now)
	if err != nil {
		t.Fatal(err)
	}
	if n := traffic(base.WithPositive(p), "r1", []string{"/", "/busca?q=mesa", "/produto/123"}); n != 1200 {
		t.Fatalf("round 1: %d shape lines, want 1200", n)
	}
	raw1, _ := learn()
	if err := os.WriteFile(modelFile, raw1, 0o600); err != nil {
		t.Fatal(err)
	}
	fp1 := positive.Fingerprint(raw1)

	// The defect: with the model in force and no -positive-shapes (observe, or learn before the fix), no shape line.
	off, _, _, err := loadPositive(positiveFlags{key: keyFile, model: modelFile, state: stateFile}, k, 65536, now)
	if err != nil || off.Model == nil || off.LogShapes {
		t.Fatalf("model without the flag: %+v %v", off, err)
	}
	if n := countShapes(t, base.WithPositive(off), sink, "/carrinho"); n != 0 {
		t.Fatalf("model without -positive-shapes logged %d shapes: the journal would grow in observe", n)
	}
	journalBefore := len(journal)

	// Round 2 in learn: the model is in force (re-read by the WAF) and the shapes keep coming, the new route included.
	p2, _, _, err := loadPositive(learnFlags, k, 65536, now)
	if err != nil || p2.Model == nil || !p2.LogShapes || p2.Block {
		t.Fatalf("learn with a model: %+v %v", p2, err)
	}
	if n := traffic(base.WithPositive(p2), "r2", []string{"/carrinho", "/busca?q=mesa", "/carrinho?item=7"}); n != 1200 {
		t.Fatalf("round 2 with a model in force: %d shape lines, want 1200 (the shapes stopped)", n)
	}
	if len(journal) != journalBefore+1200 {
		t.Fatalf("journal %d, want %d", len(journal), journalBefore+1200)
	}
	raw2, _ := learn()
	if fp2 := positive.Fingerprint(raw2); fp2 == fp1 {
		t.Fatalf("second round learned the same model %s: frozen on the first", fp1)
	}
	// The new model, in force, knows the route that only appeared after the first model.
	if err := os.WriteFile(modelFile, raw2, 0o600); err != nil {
		t.Fatal(err)
	}
	obs, _, _, err := loadPositive(positiveFlags{key: keyFile, model: modelFile, state: stateFile}, k, 65536, now)
	if err != nil || obs.Model == nil {
		t.Fatalf("second model: %+v %v", obs, err)
	}
	_ = sink.take()
	_ = base.WithPositive(obs).Inspect(installReq("n1", "app.example.com", "/carrinho"))
	_ = base.WithPositive(off).Inspect(installReq("n0", "app.example.com", "/carrinho")) // the first model, for contrast
	log := strings.Join(sink.take(), "\n")
	if strings.Contains(log, `would-refuse tx="n1"`) {
		t.Errorf("the second model does not know /carrinho:\n%s", log)
	}
	if !strings.Contains(log, `would-refuse tx="n0"`) {
		t.Errorf("the first model already knew /carrinho, the test proves nothing:\n%s", log)
	}
}

// countShapes sends 10 requests to path and counts the shape lines the inspector logs.
func countShapes(t *testing.T, in *waf.Inspector, sink *lineSink, path string) int {
	t.Helper()
	_ = sink.take()
	for i := 0; i < 10; i++ {
		_ = in.Inspect(installReq(fmt.Sprintf("c%d", i), "app.example.com", path))
	}
	n := 0
	for _, line := range sink.take() {
		if _, _, ok := positive.ParseShapeLine(line); ok {
			n++
		}
	}
	return n
}
