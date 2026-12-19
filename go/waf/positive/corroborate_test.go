// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"fmt"
	"reflect"
	"testing"

	"possessiosec.com/possessio/go/internal/seeded"
)

func shapeOf(route, name, class, hash string, n int) Shape {
	return Shape{Site: "app.example", Route: route, Media: "application/x-www-form-urlencoded", Encoding: "identity",
		Fields: 1, Values: map[string][]Value{name: {{Type: "string", Classes: []string{class}, Len: n, Hash: hash}}}}
}

// within says whether every item and bound of a is in b: a refuses at least what b refuses.
func within(a, b *Model) error {
	for sn, s := range a.Sites {
		bs := b.Sites[sn]
		if bs == nil {
			return fmt.Errorf("site %q", sn)
		}
		for h := range s.Headers {
			if !bs.Headers[h] {
				return fmt.Errorf("header %q", h)
			}
		}
		for rn, r := range s.Routes {
			br := bs.Routes[rn]
			if br == nil {
				return fmt.Errorf("route %q", rn)
			}
			for k := range r.Media {
				if !br.Media[k] {
					return fmt.Errorf("media %q", k)
				}
			}
			for k := range r.Encodings {
				if !br.Encodings[k] {
					return fmt.Errorf("encoding %q", k)
				}
			}
			if (r.Chunked && !br.Chunked) || r.MaxFields > br.MaxFields || r.MaxParts > br.MaxParts || r.MaxPartHeaders > br.MaxPartHeaders {
				return fmt.Errorf("route bounds of %q", rn)
			}
			for k, v := range r.MaxList {
				if v > br.MaxList[k] {
					return fmt.Errorf("list %q", k)
				}
			}
			for nn, n := range r.Names {
				bn := br.Names[nn]
				if bn == nil {
					return fmt.Errorf("name %q", nn)
				}
				for k := range n.Types {
					if !bn.Types[k] {
						return fmt.Errorf("type %q of %q", k, nn)
					}
				}
				for k := range n.Classes {
					if !bn.Classes[k] {
						return fmt.Errorf("class %q of %q", k, nn)
					}
				}
				if n.MaxLen > bn.MaxLen || (n.Repeated && !bn.Repeated) || (!n.Ints && bn.Ints) {
					return fmt.Errorf("bounds of %q", nn)
				}
			}
		}
	}
	return nil
}

func learnAll(shapes map[string][]Shape) (*SourceLearner, []*Model) {
	l := NewSourceLearner()
	for src, ss := range shapes {
		for _, s := range ss {
			l.Add(s, src)
		}
	}
	var per []*Model
	for _, m := range l.per {
		per = append(per, m)
	}
	return l, per
}

// CT-01 (BK-PM20): with k = 1 the corroborated model is the plain union.
func TestCorroborateOneIsTheUnion(t *testing.T) {
	shapes := map[string][]Shape{
		"a": {shapeOf("POST /2", "q", ClassLower, "h1", 5), shapeOf("POST /2", "q", ClassDigit, "h2", 9)},
		"b": {shapeOf("POST /2", "page", ClassDigit, "h3", 2)},
	}
	_, per := learnAll(shapes)
	plain := New()
	for _, ss := range shapes {
		for _, s := range ss {
			plain.Learn(s)
		}
	}
	got := Corroborate(per, 1)
	if err := within(got, plain); err != nil {
		t.Fatalf("corroborated has more than the union: %v", err)
	}
	if err := within(plain, got); err != nil {
		t.Fatalf("the union has more than corroborated with k=1: %v", err)
	}
}

// CT-02 (BK-PM20): an item shown by fewer than k sources is not in force; a bound is the k-th largest.
func TestCorroborateNeedsKSources(t *testing.T) {
	shapes := map[string][]Shape{}
	for i := 0; i < 5; i++ {
		shapes[fmt.Sprint("s", i)] = []Shape{shapeOf("POST /2", "q", ClassLower, fmt.Sprint("h", i), 10+i)}
	}
	shapes["s0"] = append(shapes["s0"], shapeOf("POST /2", "debug", ClassOther, "x", 400), shapeOf("POST /2", "q", ClassOther, "y", 900))
	shapes["s1"] = append(shapes["s1"], shapeOf("POST /2", "debug", ClassOther, "x", 400))
	_, per := learnAll(shapes)
	m := Corroborate(per, 3)
	r := m.Sites["app.example"].Routes["POST /2"]
	if r == nil || r.Names["q"] == nil {
		t.Fatalf("the route and the name five sources showed must be in force: %+v", m.Sites)
	}
	if r.Names["debug"] != nil {
		t.Errorf("a name two sources showed is in force with k=3")
	}
	if q := r.Names["q"]; q.Classes[ClassOther] || q.MaxLen != 13 {
		t.Errorf("class one source showed is in force, or the bound is not the third largest: classes %v, max_len %d", q.Classes, q.MaxLen)
	}
}

// CT-03 (BK-PM21, ST-1101): fewer than k sources acting together cannot widen the model beyond what the others showed.
func TestCorroborateFewerThanKCannotWiden(t *testing.T) {
	r := seeded.New(20261218)
	classes := []string{ClassLower, ClassUpper, ClassDigit, ClassSpace, ClassOther}
	for round := 0; round < 300; round++ {
		k := 2 + r.IntN(3)
		honest := map[string][]Shape{}
		for i := 0; i < k+r.IntN(6); i++ {
			for j := 0; j < 1+r.IntN(6); j++ {
				honest[fmt.Sprint("h", i)] = append(honest[fmt.Sprint("h", i)],
					shapeOf(fmt.Sprint("POST /", 1+r.IntN(2)), fmt.Sprint("p", r.IntN(3)), classes[r.IntN(3)], fmt.Sprint("v", r.IntN(4)), 1+r.IntN(20)))
			}
		}
		all := map[string][]Shape{}
		for s, ss := range honest {
			all[s] = ss
		}
		for i := 0; i < k-1; i++ {
			for j := 0; j < 8; j++ {
				all[fmt.Sprint("attacker", i)] = append(all[fmt.Sprint("attacker", i)],
					shapeOf(fmt.Sprint("POST /", 1+r.IntN(4)), fmt.Sprint("p", r.IntN(6)), classes[r.IntN(5)], fmt.Sprint("evil", r.IntN(3)), 1+r.IntN(5000)))
			}
		}
		_, perHonest := learnAll(honest)
		_, perAll := learnAll(all)
		union := Corroborate(perHonest, 1)
		if err := within(Corroborate(perAll, k), union); err != nil {
			t.Fatalf("round %d, k=%d: %d sources widened the model beyond what the others showed: %v", round, k, k-1, err)
		}
	}
}

// CT-04 (BK-PM23, BK-PM24, ST-1102): retraction is the model built without the source, and it never widens the model.
func TestRetractionRebuildsAndOnlyNarrows(t *testing.T) {
	p := DefaultPolicy()
	p.MinLearnedRequests, p.MinLearnedSources, p.MaxLearnedShare, p.MinItemSources = 1000, 10, 0.2, 3
	shapes := map[string][]Shape{}
	for i := 0; i < 12; i++ {
		for j := 0; j < 100; j++ {
			shapes[fmt.Sprint("s", i)] = append(shapes[fmt.Sprint("s", i)], shapeOf("POST /2", "q", ClassLower, fmt.Sprint("h", j%3), 8))
		}
	}
	for _, s := range []string{"s0", "s1", "s2"} { // three sources that also teach a wider q
		shapes[s][0] = shapeOf("POST /2", "q", ClassOther, "z", 700)
	}
	l, _ := learnAll(shapes)
	before, err := l.Finish(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if q := before.Sites["app.example"].Routes["POST /2"].Names["q"]; !q.Classes[ClassOther] || q.MaxLen != 700 {
		t.Fatalf("three sources corroborate the wider q before retraction: %+v", q)
	}
	after, err := l.Finish(p, []string{"s0"})
	if err != nil {
		t.Fatal(err)
	}
	if q := after.Sites["app.example"].Routes["POST /2"].Names["q"]; q.Classes[ClassOther] || q.MaxLen != 8 {
		t.Errorf("what s0 and only two others supported is still in force after retracting s0: %+v", q)
	}
	if err := within(after, before); err != nil {
		t.Errorf("retraction widened the model: %v", err)
	}
	if after.Provenance.Retracted != 1 || after.Provenance.RetractionID != RetractionID([]string{"s0"}) || after.Sources != 11 {
		t.Errorf("provenance after retraction: %+v, sources %d", after.Provenance, after.Sources)
	}
	delete(shapes, "s0")
	l2, _ := learnAll(shapes)
	rebuilt, err := l2.Finish(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt.Provenance = after.Provenance
	if !reflect.DeepEqual(rebuilt, after) {
		t.Errorf("the model after retraction is not the model learned without the source")
	}
	if _, err := l.Finish(p, []string{"s0", "s1", "s2"}); err == nil {
		t.Errorf("a retraction that leaves fewer sources than the policy needs must refuse the model")
	}
}

// CT-05 (BK-PM22): fewer than k sources can neither add a value to an enumeration nor turn it into free values.
func TestCorroborateEnumeration(t *testing.T) {
	shapes := map[string][]Shape{}
	for i := 0; i < 6; i++ {
		for j := 0; j < 30; j++ {
			shapes[fmt.Sprint("s", i)] = append(shapes[fmt.Sprint("s", i)], shapeOf("POST /2", "order", ClassLower, fmt.Sprint("v", j%3), 4))
		}
	}
	for j := 0; j < 30; j++ {
		shapes["s0"] = append(shapes["s0"], shapeOf("POST /2", "order", ClassLower, fmt.Sprint("evil", j), 4))
	}
	_, per := learnAll(shapes)
	n := Corroborate(per, 3).Sites["app.example"].Routes["POST /2"].Names["order"]
	if !n.enumeration() || len(n.Distinct) != 3 {
		t.Errorf("one source broke or widened the enumeration: distinct %v", n.Distinct)
	}
}

// CT-06 (BK-PM25): the model file round-trips its provenance and refuses a malformed one.
func TestProvenanceRoundTrip(t *testing.T) {
	m := New()
	m.Provenance = &Provenance{Corroboration: 3, AppVersion: "ab" + fmt.Sprintf("%062d", 0), Retracted: 2, RetractionID: RetractionID([]string{"a", "b"})}
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(raw)
	if err != nil || !reflect.DeepEqual(got.Provenance, m.Provenance) {
		t.Fatalf("round trip: %v, %+v", err, got)
	}
	for _, bad := range []string{
		`{"format":"` + Format + `","learned":0,"sources":0,"sites":{},"provenance":{"corroboration":0}}`,
		`{"format":"` + Format + `","learned":0,"sources":0,"sites":{},"provenance":{"corroboration":3,"app_version":"zz"}}`,
		`{"format":"` + Format + `","learned":0,"sources":0,"sites":{},"provenance":{"corroboration":3,"retracted":1}}`,
		`{"format":"` + Format + `","learned":0,"sources":0,"sites":{},"provenance":7}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted a malformed provenance: %s", bad)
		}
	}
}
