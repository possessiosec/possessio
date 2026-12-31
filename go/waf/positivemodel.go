// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"fmt"
	"strings"

	"github.com/corazawaf/coraza/v3"
	ctypes "github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"

	"possessiosec.com/possessio/go/waf/positive"
)

// RulePositive is the local rule id of a refusal by the positive model (BK-PM7), outside the CRS range.
const RulePositive = 18050

// Positive is the positive model as the inspector runs it (spec/suite/positive-model.md). The caller decides Block
// with positive.CanBlock: it is false by default and while the model is only observed.
type Positive struct {
	Extractor positive.Extractor
	Model     *positive.Model // nil: learning, only shapes are logged
	Block     bool
	LogShapes bool // log the shape of every request, also with a model (to learn the next one)
}

// WithPositive returns a copy of the inspector that also runs the positive model after its rules. The model only
// adds refusals: a request the rules refuse never reaches it, and in observe it never changes a verdict. The one
// exception is an exact file the model learned: rule 933180 does not read its path, in observe too, so that the WAF and
// the model accept and count the same request in the same way (BK-WAF74).
func (in *Inspector) WithPositive(p *Positive) *Inspector {
	c := *in
	c.positive, c.exact = p, nil
	if p != nil && p.Model != nil && p.Model.HasExact() {
		w, err := newExactEngine(in.cfg, in.log)
		if err != nil {
			// Sem o motor da exceção valem as regras inteiras: o arquivo segue recusado.
			in.log.Printf("possessio-waf: ALARM cannot compile the exact file rules, keeping rule %d on every path: %v", positive.RuleVariableCall, err)
			return &c
		}
		c.exact = w
	}
	return &c
}

// exactDirective takes the path, and only the path, out of rule 933180. It is part of what RuleSetVersion names.
func exactDirective() string {
	return fmt.Sprintf(`SecRuleUpdateTargetById %d "!REQUEST_FILENAME"`, positive.RuleVariableCall)
}

// newExactEngine is the CRS engine of the exact files: the directives of the configuration plus one, which takes the
// path, and only the path, out of rule 933180. Cookies and every other target stay, and so does every other rule.
func newExactEngine(c Config, log Logger) (coraza.WAF, error) {
	ds, err := c.Directives()
	if err != nil {
		return nil, err
	}
	return newCRSEngine(append(ds, exactDirective()), log)
}

// crsEngine is the CRS engine for this request: the main one, unless the model in place knows the file by its exact
// path and would let the whole request pass.
func (in *Inspector) crsEngine(r Request) coraza.WAF {
	if in.exact == nil {
		return in.waf
	}
	if _, s := in.shape(r); in.positive.Model.KnowsExact(s) {
		return in.exact
	}
	return in.waf
}

// Positive is the positive model the inspector runs, or nil.
func (in *Inspector) Positive() *Positive { return in.positive }

// shape is the request as the positive model sees it, and its request id.
func (in *Inspector) shape(r Request) (rid string, s positive.Shape) {
	var method, path, authority string
	hs := make([][2]string, 0, len(r.Headers))
	for _, h := range r.Headers {
		switch h[0] {
		case ":method":
			method = h[1]
		case ":path":
			path = h[1]
		case ":authority":
			authority = h[1]
		case "x-request-id":
			rid = h[1]
		}
		if !strings.HasPrefix(h[0], ":") {
			hs = append(hs, h)
		}
	}
	return rid, in.positive.Extractor.Extract(positive.Request{Site: positive.SiteOf(authority), Method: method, Path: path, Headers: hs, Body: r.Body, Provider: r.Provider})
}

// callElsewhere says whether rule 933180 matched a target other than the path. The log line of a match does not name
// its target, so this is where it is known.
func callElsewhere(tx ctypes.Transaction) bool {
	for _, m := range tx.MatchedRules() {
		if m.Rule().ID() != positive.RuleVariableCall {
			continue
		}
		for _, d := range m.MatchedDatas() {
			if d.Variable() != variables.RequestFilename {
				return true
			}
		}
	}
	return false
}

// judgePositive runs the model. An exact file whose request also carries a call elsewhere (a cookie, for example) logs
// no shape: it teaches nothing and excuses nothing (BK-PM50).
func (in *Inspector) judgePositive(r Request, elsewhere bool) (Verdict, bool) {
	p := in.positive
	rid, s := in.shape(r)
	if (p.Model == nil || p.LogShapes) && (s.Exact == "" || !elsewhere) {
		if line, ok := positive.ShapeLine(rid, s); ok {
			in.log.Printf("%s", line)
		}
	}
	if p.Model == nil {
		return Verdict{}, false
	}
	rs := p.Model.Judge(s)
	if len(rs) == 0 {
		return Verdict{}, false
	}
	in.log.Printf("%s", positive.VerdictLine(rid, p.Block, rs))
	if !p.Block {
		return Verdict{}, false
	}
	return Verdict{Block: true, WouldBlock: true, Status: 403, Rule: RulePositive}, true
}
