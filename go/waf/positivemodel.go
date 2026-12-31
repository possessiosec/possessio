// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"strings"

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
// adds refusals: a request the rules refuse never reaches it, and in observe it never changes a verdict.
func (in *Inspector) WithPositive(p *Positive) *Inspector {
	c := *in
	c.positive = p
	return &c
}

// Positive is the positive model the inspector runs, or nil.
func (in *Inspector) Positive() *Positive { return in.positive }

func (in *Inspector) judgePositive(r Request) (Verdict, bool) {
	p := in.positive
	var method, path, authority, rid string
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
	s := p.Extractor.Extract(positive.Request{Site: positive.SiteOf(authority), Method: method, Path: path, Headers: hs, Body: r.Body, Provider: r.Provider})
	if p.Model == nil || p.LogShapes {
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
