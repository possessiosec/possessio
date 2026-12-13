// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"strings"
	"testing"

	"possessiosec.com/possessio/go/waf/positive"
)

func posReq(rid, path string) Request {
	return Request{Headers: [][2]string{{":method", "GET"}, {":path", path}, {":authority", "app.example:8443"},
		{"x-request-id", rid}, {"user-agent", "Mozilla/5.0"}}}
}

func posModel(t *testing.T, ex positive.Extractor) *positive.Model {
	t.Helper()
	m := positive.New()
	for _, p := range []string{"/busca?q=mesa+de+canto", "/busca?q=cadeira"} {
		r := posReq("x", p)
		m.Learn(ex.Extract(positive.Request{Site: "app.example", Method: "GET", Path: p, Headers: [][2]string{{"user-agent", r.Headers[4][1]}}}))
	}
	return m
}

// PMT-12: learning logs shapes and judges nothing; observe logs what it would refuse and never refuses; enforce
// refuses with the local rule; a request the rules refuse never reaches the model (BK-PM7, ST-761).
func TestInspectorPositive(t *testing.T) {
	ex := positive.Extractor{Key: []byte("0123456789abcdef0123456789abcdef"), Limits: positive.DefaultLimits()}
	base, sink := newInspector(t, ModeEnforce)

	learn := base.WithPositive(&Positive{Extractor: ex})
	if v := learn.Inspect(posReq("r1", "/qualquer?x=1")); v.Block {
		t.Fatalf("learning refused: %+v", v)
	}
	if !strings.Contains(sink.all(), `positive-shape tx="r1"`) || strings.Contains(sink.all(), "would-refuse") {
		t.Fatalf("learning log: %s", sink.all())
	}

	m := posModel(t, ex)
	observe := base.WithPositive(&Positive{Extractor: ex, Model: m})
	if v := observe.Inspect(posReq("r2", "/admin")); v.Block {
		t.Fatalf("observe refused: %+v", v)
	}
	if !strings.Contains(sink.all(), `positive=would-refuse tx="r2" reason=unknown_route`) {
		t.Fatalf("observe log: %s", sink.all())
	}
	if v := observe.Inspect(posReq("r3", "/busca?q=sof%C3%A1+de+canto")); v.Block || strings.Contains(sink.all(), `tx="r3"`) {
		t.Fatalf("known request: %+v %s", v, sink.all())
	}

	enforce := base.WithPositive(&Positive{Extractor: ex, Model: m, Block: true})
	if v := enforce.Inspect(posReq("r4", "/busca?q=mesa&debug=1")); !v.Block || v.Rule != RulePositive || v.Status != 403 {
		t.Fatalf("enforce: %+v", v)
	}
	// Refused by CRS first: the model does not run, so it logs nothing for it.
	if v := enforce.Inspect(posReq("r5", "/busca?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")); !v.Block || v.Rule == RulePositive {
		t.Fatalf("CRS refusal: %+v", v)
	}
	if strings.Contains(sink.all(), `positive=refused tx="r5"`) || strings.Contains(sink.all(), `positive=would-refuse tx="r5"`) {
		t.Fatalf("the model ran after a rule refused: %s", sink.all())
	}
	if base.Positive() != nil || enforce.Positive() == nil {
		t.Fatal("WithPositive changed the original inspector")
	}
}
