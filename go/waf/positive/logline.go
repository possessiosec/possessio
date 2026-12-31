// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"possessiosec.com/possessio/go/jsonstrict"
)

var txID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// ShapeLine is the learning log line of one request: the shape, which carries no request value (BK-PM3).
// Requests without a usable request id are not logged: they could not be matched to the gate's answer.
func ShapeLine(tx string, s Shape) (string, bool) {
	if !txID.MatchString(tx) {
		return "", false
	}
	b, err := json.Marshal(s)
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("possessio-waf positive-shape tx=%q %s", tx, b), true
}

// VerdictLine is the log line of a request the model would refuse (observe) or refused (enforce). It names the
// first reason and the parameter only when the model learned that name.
func VerdictLine(tx string, refused bool, rs []Reason) string {
	what := "would-refuse"
	if refused {
		what = "refused"
	}
	if !txID.MatchString(tx) {
		tx = "-"
	}
	name := strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, rs[0].Name)
	if len(name) > 128 {
		name = name[:128]
	}
	return fmt.Sprintf("possessio-waf positive=%s tx=%q reason=%s name=%q reasons=%d", what, tx, rs[0].Code, name, len(rs))
}

var (
	shapeLine   = regexp.MustCompile(`possessio-waf positive-shape tx="([A-Za-z0-9._:-]{1,128})" (\{.*\})$`)
	verdictLine = regexp.MustCompile(`possessio-waf positive=(would-refuse|refused) tx="([A-Za-z0-9._:-]{1,128})" `)
)

// ParseVerdictLine returns the request id of a would-refuse or refused line.
func ParseVerdictLine(line string) (string, bool) {
	g := verdictLine.FindStringSubmatch(line)
	if g == nil {
		return "", false
	}
	return g[2], true
}

// ParseShapeLine reads a learning log line with the strict parser. A malformed line is ignored (ok false).
func ParseShapeLine(line string) (string, Shape, bool) {
	g := shapeLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	if g == nil {
		return "", Shape{}, false
	}
	o, err := jsonstrict.ParseObject(g[2])
	if err != nil {
		return "", Shape{}, false
	}
	str := func(k string) string { s, _ := o[k].(string); return s }
	chunked, _ := o["chunked"].(bool)
	var c counts
	s := Shape{Site: str("site"), Route: str("route"), Media: str("media"), Encoding: str("enc"), Chunked: chunked,
		Fields: c.num("fields", o["fields"]), Parts: c.num("parts", o["parts"]),
		PartHeaders: c.num("part_headers", o["part_headers"]), Lists: c.ints("lists", o["lists"]), Headers: strs(o["headers"]), Values: map[string][]Value{},
		Dir: str("dir"), Ext: str("ext"), Invalid: str("invalid"), Limit: str("limit")}
	s.Static, _ = o["static"].(bool)
	s.Files, _ = o["files"].(bool)
	if !s.filesWhole() {
		s.Dir, s.Ext, s.Static, s.Files = "", "", false, false // learned as a line from before the file fields
	}
	if s.Exact = str("exact"); s.Exact != "" && (!s.Files || s.Dir == "" || !fileHash.MatchString(s.Exact)) {
		return "", Shape{}, false // as an ordinary line it would teach the characters of the name (BK-PM50)
	}
	vals, _ := o["values"].(map[string]any)
	for name, lv := range vals {
		l, _ := lv.([]any)
		for _, e := range l {
			vo, ok := e.(map[string]any)
			if !ok {
				return "", Shape{}, false
			}
			t, _ := vo["t"].(string)
			h, _ := vo["h"].(string)
			i, _ := vo["i"].(bool)
			s.Values[name] = append(s.Values[name], Value{Type: t, Classes: strs(vo["c"]), Len: c.num("n", vo["n"]), Int: i, Hash: h})
		}
	}
	if s.Site == "" || s.Route == "" || c.bad != "" {
		return "", Shape{}, false
	}
	return g[1], s, true
}

func strs(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, e := range l {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// Learner builds a model from the learning log, only from requests the gate allowed with a status below 400 and
// that no WAF rule would refuse (BK-PM4), and refuses to hand over a model learned from too little (BK-PM5).
type Learner struct {
	m         *Model
	perSource map[string]int
	files     map[string]int // of them, the ones whose line had the file fields (BK-PM38)
}

func NewLearner() *Learner {
	return &Learner{m: New(), perSource: map[string]int{}, files: map[string]int{}}
}

// Add learns one shape from a source. It says whether the shape taught anything.
func (l *Learner) Add(s Shape, source string) bool {
	// This learner does not know how many sources showed an item, and an exact file needs three (BK-PM50).
	if s.Exact != "" || !l.m.Learn(s) {
		return false
	}
	l.perSource[source]++
	if s.Files {
		l.files[source]++
	}
	return true
}

// Finish returns the model if it was learned from enough requests and sources, with no source above its share.
func (l *Learner) Finish(p Policy) (*Model, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	n := l.m.Learned
	if n < p.MinLearnedRequests || len(l.perSource) < p.MinLearnedSources {
		return nil, fmt.Errorf("positive: learned %d requests from %d sources, need %d from %d",
			n, len(l.perSource), p.MinLearnedRequests, p.MinLearnedSources)
	}
	for _, k := range l.perSource {
		if float64(k) > p.MaxLearnedShare*float64(n) {
			return nil, fmt.Errorf("positive: one source gave %d of %d learned requests, above %g", k, n, p.MaxLearnedShare)
		}
	}
	l.m.Sources = len(l.perSource)
	files := make([]int, 0, len(l.files))
	for _, k := range l.files {
		files = append(files, k)
	}
	l.m.FilesSources, l.m.FileTypes = len(files), p.enoughFiles(files)
	return l.m, nil
}
