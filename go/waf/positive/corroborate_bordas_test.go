// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"fmt"
	"reflect"
	"testing"
	"testing/fstest"
)

// Edges of the corroborated learner: each case sits exactly on a threshold (k sources, the volume floors, the
// nine-value cap), where an off-by-one in the rule would widen or narrow the model without any other test noticing.

// handModel is one source's model with a single site, route and name, shaped by f.
func handModel(f func(r *Route, n *Name)) *Model {
	n := &Name{N: 1, Types: map[string]bool{"string": true}, Classes: map[string]bool{ClassLower: true}, MaxLen: 4,
		Distinct: map[string]int{}, Ints: true}
	r := &Route{Media: map[string]bool{"application/json": true}, Encodings: map[string]bool{"identity": true},
		Names: map[string]*Name{"q": n}, MaxFields: 1, MaxList: map[string]int{}}
	if f != nil {
		f(r, n)
	}
	m := New()
	m.Learned = 1
	m.Sites["app.example"] = &Site{Headers: map[string]bool{}, Routes: map[string]*Route{"/r": r}}
	return m
}

func onlyRoute(t *testing.T, m *Model) (*Route, *Name) {
	t.Helper()
	s := m.Sites["app.example"]
	if s == nil {
		t.Fatalf("site missing with exactly k sources")
	}
	r := s.Routes["/r"]
	if r == nil {
		t.Fatalf("route missing with exactly k sources")
	}
	return r, r.Names["q"]
}

func TestCorroborateExactlyKSourcesKeepSiteRouteAndFlags(t *testing.T) {
	both := func(r *Route, n *Name) { r.Chunked, n.Repeated = true, true }
	m := Corroborate([]*Model{handModel(both), handModel(both)}, 2)
	r, n := onlyRoute(t, m)
	if n == nil {
		t.Fatalf("name missing with exactly k sources")
	}
	if !r.Chunked || !n.Repeated {
		t.Errorf("chunked %v repeated %v: two of two sources showed them", r.Chunked, n.Repeated)
	}
	m = Corroborate([]*Model{handModel(both), handModel(nil)}, 2)
	r, n = onlyRoute(t, m)
	if r.Chunked || n.Repeated {
		t.Errorf("chunked %v repeated %v: only one of two sources showed them", r.Chunked, n.Repeated)
	}
}

func TestCorroborateIntsNeedKNonIntSourcesToFall(t *testing.T) {
	nonInt := func(_ *Route, n *Name) { n.Ints = false }
	_, n := onlyRoute(t, Corroborate([]*Model{handModel(nonInt), handModel(nil)}, 2))
	if !n.Ints {
		t.Errorf("one source with a non-integer value turned the name into free text")
	}
	_, n = onlyRoute(t, Corroborate([]*Model{handModel(nonInt), handModel(nonInt)}, 2))
	if n.Ints {
		t.Errorf("two of two sources showed a non-integer value and the name stayed integer")
	}
}

func TestCorroborateListBoundSeenByFewerThanKIsDropped(t *testing.T) {
	list := func(r *Route, _ *Name) { r.MaxList["ids"] = 5 }
	r, _ := onlyRoute(t, Corroborate([]*Model{handModel(list), handModel(nil)}, 2))
	if v, ok := r.MaxList["ids"]; ok {
		t.Errorf("list bound %d kept from one source of two", v)
	}
	r, _ = onlyRoute(t, Corroborate([]*Model{handModel(list), handModel(list)}, 2))
	if r.MaxList["ids"] != 5 {
		t.Errorf("list bound %d, want 5 from two sources", r.MaxList["ids"])
	}
}

func TestCorroborateValueOfOneSourceStaysOut(t *testing.T) {
	a := func(_ *Route, n *Name) { n.Distinct["A"] = 1 }
	ab := func(_ *Route, n *Name) { n.Distinct["A"], n.Distinct["B"] = 1, 1 }
	_, n := onlyRoute(t, Corroborate([]*Model{handModel(ab), handModel(a)}, 2))
	if want := map[string]int{"A": 2}; !reflect.DeepEqual(n.Distinct, want) {
		t.Errorf("values %v, want %v: B came from one source only", n.Distinct, want)
	}
}

func TestCorroborateKeepsTheNineMostFrequentValues(t *testing.T) {
	m := handModel(func(_ *Route, n *Name) {
		for i := range 10 {
			n.Distinct[fmt.Sprintf("h%d", i)] = 2 + i // h0 is the rarest and the smallest hash
		}
	})
	_, n := onlyRoute(t, Corroborate([]*Model{m}, 1))
	if len(n.Distinct) != 9 {
		t.Fatalf("%d values, want 9", len(n.Distinct))
	}
	if _, ok := n.Distinct["h0"]; ok {
		t.Errorf("the rarest value was kept and a more frequent one dropped: %v", n.Distinct)
	}
	if n.Distinct["h9"] != 11 {
		t.Errorf("the most frequent value is missing: %v", n.Distinct)
	}
}

func TestAppChangedAlarmsOnlyWhenEnforcing(t *testing.T) {
	if d := AppChanged(State{Mode: ModeEnforce}); !d.Alarm || d.Action != ActionRestart {
		t.Errorf("enforcing model on another version: %+v, want restart with alarm", d)
	}
	if d := AppChanged(State{Mode: ModeObserve}); d.Alarm {
		t.Errorf("observing model on another version raised an alarm: %+v", d)
	}
}

// edgePolicy is the loosest valid policy: 1000 requests from 10 sources, 10 % per source.
func edgePolicy() Policy {
	p := DefaultPolicy()
	p.MinLearnedRequests, p.MinLearnedSources, p.MaxLearnedShare, p.MinItemSources = 1000, 10, 0.1, 1
	return p
}

func tenSources(learned int) *SourceLearner {
	l := NewSourceLearner()
	for i := range 10 {
		m := handModel(nil)
		m.Learned = learned
		l.per[fmt.Sprintf("s%d", i)] = m
	}
	return l
}

func TestFinishAcceptsExactlyTheFloors(t *testing.T) {
	// 10 sources of 100 requests: exactly 1000 requests, 10 sources and a 10 % share each.
	if _, err := tenSources(100).Finish(edgePolicy(), nil); err != nil {
		t.Errorf("a model exactly at the floors was refused: %v", err)
	}
	l := tenSources(100)
	l.per["s0"].Learned = 99 // 999 requests
	if _, err := l.Finish(edgePolicy(), nil); err == nil {
		t.Errorf("999 learned requests passed a floor of 1000")
	}
}

func TestFinishRetractionOfUnknownSourceLeavesNoRetractionID(t *testing.T) {
	m, err := tenSources(100).Finish(edgePolicy(), []string{"not-a-source"})
	if err != nil {
		t.Fatal(err)
	}
	if m.Provenance.Retracted != 0 || m.Provenance.RetractionID != "" {
		t.Errorf("provenance %+v: nothing was retracted", *m.Provenance)
	}
}

func TestAppVersionRefusesMoreFilesThanTheBound(t *testing.T) {
	defer func(v int) { maxAppFiles = v }(maxAppFiles)
	maxAppFiles = 2
	two := fstest.MapFS{"a": {Data: []byte("a")}, "b": {Data: []byte("b")}}
	if _, n, err := AppVersion(two, nil); err != nil || n != 2 {
		t.Errorf("exactly the bound: %d %v", n, err)
	}
	two["c"] = &fstest.MapFile{Data: []byte("c")}
	if _, _, err := AppVersion(two, nil); err == nil {
		t.Errorf("one file above the bound was read")
	}
}
