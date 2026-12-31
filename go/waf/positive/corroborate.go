// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
)

// Corroborated learning (BK-PM20..PM26). The plain learner takes the union of every shape: one allowed request
// from one source adds a parameter name, a character class or a larger bound to the model, for good. Here each
// source teaches a model of its own, and an item enters the model in force only when at least k distinct sources
// showed it; a bound is the k-th largest among the sources. Two consequences, both checked by tests and by the
// formal model:
//
//   - fewer than k sources acting together cannot widen the model beyond what the other sources showed
//     (BK-PM21): every admitted item was shown by at least one of the others, every bound is at most their largest;
//   - a source judged bad afterwards is retracted by building the model again without it (BK-PM23): what only that
//     source and fewer than k others supported leaves the model, and nothing else changes. Retraction never
//     widens the model (BK-PM24).
//
// The design follows the write-time admission gate of consolidated axiomatic knowledge networks (an item is
// tentative until corroborated, and only consolidated items are in force) and the retraction by recorded support
// of truth maintenance systems; see spec/suite/positive-model.md §8.

// Provenance is what the model file records about how it was built. It carries no source identifier: the
// retraction list is named by a digest.
type Provenance struct {
	Source        string `json:"source,omitempty"`        // what a source was: "address" or "device" (BK-PM27)
	Corroboration int    `json:"corroboration"`           // k: distinct sources an item needs
	AppVersion    string `json:"app_version,omitempty"`   // release manifest hash of the application it was learned on
	Retracted     int    `json:"retracted,omitempty"`     // sources left out by retraction
	RetractionID  string `json:"retraction_id,omitempty"` // first 64 bits of SHA-256 of the sorted retraction list
}

var appVersion = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidAppVersion reports whether s is an application version: the SHA-256 of its release manifest, in lowercase hex.
func ValidAppVersion(s string) bool { return appVersion.MatchString(s) }

// RetractionID names a retraction list without listing it.
func RetractionID(sources []string) string {
	if len(sources) == 0 {
		return ""
	}
	s := append([]string(nil), sources...)
	sort.Strings(s)
	h := sha256.New()
	for _, x := range s {
		_, _ = fmt.Fprintf(h, "%d:%s\n", len(x), x) // hash.Hash.Write never fails
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// AppChanged is the decision for a model learned on another version of the application: back to observe, with the
// clock restarted at every evaluation, so it never enforces until a model learned on the version in place is
// installed (BK-PM26). It is an alarm when the model was enforcing.
func AppChanged(s State) Decision {
	return Decision{Action: ActionRestart, Reason: WhyAppChanged, Alarm: s.Mode == ModeEnforce}
}

// SourceLearner keeps one model per source.
type SourceLearner struct {
	// ExactOrigin says which origin a source counts as for the exact files (BK-PM50), and only for them; empty is none.
	// nil counts every source as itself.
	ExactOrigin func(source string) string

	per map[string]*Model
}

func NewSourceLearner() *SourceLearner { return &SourceLearner{per: map[string]*Model{}} }

// Add learns one shape from a source. It says whether the shape taught anything.
func (l *SourceLearner) Add(s Shape, source string) bool {
	m := l.per[source]
	if m == nil {
		m = New()
	}
	if !m.Learn(s) {
		return false
	}
	l.per[source] = m
	return true
}

// Finish builds the model in force from the sources that were not retracted. The volume rules of BK-PM5 apply to
// what is left after retraction: a retraction that leaves too little refuses the model instead of shrinking the
// evidence silently.
func (l *SourceLearner) Finish(p Policy, retracted []string) (*Model, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, s := range retracted {
		out[s] = true
	}
	var kept []*Model
	var origins []string
	n, left := 0, 0
	for src, m := range l.per {
		if out[src] {
			left++
			continue
		}
		if m.Learned == 0 {
			continue // it showed only exact files, which do not count towards the floors (BK-PM50)
		}
		kept = append(kept, m)
		if l.ExactOrigin != nil {
			src = l.ExactOrigin(src)
		}
		origins = append(origins, src)
		n += m.Learned
	}
	if n < p.MinLearnedRequests || len(kept) < p.MinLearnedSources {
		return nil, fmt.Errorf("positive: learned %d requests from %d sources, need %d from %d",
			n, len(kept), p.MinLearnedRequests, p.MinLearnedSources)
	}
	for _, m := range kept {
		if float64(m.Learned) > p.MaxLearnedShare*float64(n) {
			return nil, fmt.Errorf("positive: one source gave %d of %d learned requests, above %g", m.Learned, n, p.MaxLearnedShare)
		}
	}
	k := max(p.MinItemSources, 1)
	m := Corroborate(kept, k)
	m.keepExact(kept, origins, max(k, minExactSources))
	files := make([]int, 0, len(kept))
	for _, s := range kept {
		files = append(files, s.FilesLearned)
	}
	m.FileTypes = p.enoughFiles(files)
	m.Provenance = &Provenance{Corroboration: k, Retracted: left}
	if left > 0 {
		m.Provenance.RetractionID = RetractionID(retracted)
	}
	return m, nil
}

// Corroborate merges per-source models: a set item needs k of them, a bound is the k-th largest. With k = 1 it is
// the plain union. The order of the models does not matter.
func Corroborate(per []*Model, k int) *Model {
	if k < 1 {
		k = 1
	}
	m := New()
	m.Sources = len(per)
	sites := map[string][]*Site{}
	for _, pm := range per {
		m.Learned += pm.Learned
		m.FilesLearned += pm.FilesLearned
		if pm.FilesLearned > 0 {
			m.FilesSources++
		}
		for name, s := range pm.Sites {
			sites[name] = append(sites[name], s)
		}
	}
	for name, ss := range sites {
		if len(ss) < k {
			continue
		}
		site := &Site{Headers: map[string]bool{}, Routes: map[string]*Route{}}
		var hs []map[string]bool
		routes := map[string][]*Route{}
		for _, s := range ss {
			hs = append(hs, s.Headers)
			for rn, r := range s.Routes {
				routes[rn] = append(routes[rn], r)
			}
		}
		site.Headers = atLeast(hs, k)
		for rn, rs := range routes {
			if len(rs) >= k {
				site.Routes[rn] = corroborateRoute(rs, k)
			}
		}
		m.Sites[name] = site
	}
	m.FileTypes = m.FilesLearned > 0 && m.FilesLearned == m.Learned
	return m
}

func corroborateRoute(rs []*Route, k int) *Route {
	r := &Route{Names: map[string]*Name{}, MaxList: map[string]int{}}
	var media, enc []map[string]bool
	var fields, parts, partHeaders []int
	chunked := 0
	lists := map[string][]int{}
	names := map[string][]*Name{}
	for _, x := range rs {
		media, enc = append(media, x.Media), append(enc, x.Encodings)
		fields, parts, partHeaders = append(fields, x.MaxFields), append(parts, x.MaxParts), append(partHeaders, x.MaxPartHeaders)
		if x.Chunked {
			chunked++
		}
		for key, n := range x.MaxList {
			lists[key] = append(lists[key], n)
		}
		for nn, n := range x.Names {
			names[nn] = append(names[nn], n)
		}
	}
	r.Media, r.Encodings, r.Chunked = atLeast(media, k), atLeast(enc, k), chunked >= k
	r.MaxFields, r.MaxParts, r.MaxPartHeaders = kth(fields, k), kth(parts, k), kth(partHeaders, k)
	for key, ns := range lists {
		if v := kth(ns, k); v > 0 {
			r.MaxList[key] = v
		}
	}
	corroborateFiles(r, rs, k)
	exact := make([]map[string]bool, 0, len(rs))
	for _, x := range rs {
		exact = append(exact, x.Exact)
	}
	r.Exact = atLeast(exact, max(k, minExactSources))
	for nn, ns := range names {
		if len(ns) >= k {
			r.Names[nn] = corroborateName(ns, k)
		}
	}
	return r
}

func corroborateName(ns []*Name, k int) *Name {
	n := &Name{Distinct: map[string]int{}, Ints: true}
	var types, classes []map[string]bool
	var lens []int
	repeated, nonInt := 0, 0
	seenBy, times := map[string]int{}, map[string]int{}
	for _, x := range ns {
		n.N += x.N
		types, classes, lens = append(types, x.Types), append(classes, x.Classes), append(lens, x.MaxLen)
		if x.Repeated {
			repeated++
		}
		if !x.Ints {
			nonInt++
		}
		for h, c := range x.Distinct {
			seenBy[h]++
			times[h] += c
		}
	}
	n.Types, n.Classes, n.MaxLen = atLeast(types, k), atLeast(classes, k), kth(lens, k)
	n.Repeated, n.Ints = repeated >= k, nonInt < k
	// Values. A value hash is corroborated when k sources showed it. The name is open-valued when k sources each
	// showed a value that is not corroborated: then, as in the plain learner, more than 8 distinct values are
	// recorded and the name is never an enumeration. Otherwise only corroborated values count: fewer than k sources
	// can neither add a value to an enumeration nor turn an enumeration into free values.
	open := 0
	for _, x := range ns {
		for h := range x.Distinct {
			if seenBy[h] < k {
				open++
				break
			}
		}
	}
	var hashes []string
	for h := range seenBy {
		if seenBy[h] >= k || open >= k {
			hashes = append(hashes, h)
		}
	}
	sort.Slice(hashes, func(i, j int) bool {
		if times[hashes[i]] != times[hashes[j]] {
			return times[hashes[i]] > times[hashes[j]]
		}
		return hashes[i] < hashes[j]
	})
	if len(hashes) > 9 {
		hashes = hashes[:9]
	}
	for _, h := range hashes {
		n.Distinct[h] = times[h]
	}
	return n
}

// atLeast returns the keys that are true in at least k of the sets.
func atLeast(sets []map[string]bool, k int) map[string]bool {
	count := map[string]int{}
	for _, s := range sets {
		for key, v := range s {
			if v {
				count[key]++
			}
		}
	}
	out := map[string]bool{}
	for key, c := range count {
		if c >= k {
			out[key] = true
		}
	}
	return out
}

// kth returns the k-th largest of the values, or 0 when there are fewer than k.
func kth(v []int, k int) int {
	if len(v) < k {
		return 0
	}
	s := append([]int(nil), v...)
	sort.Sort(sort.Reverse(sort.IntSlice(s)))
	return s[k-1]
}
