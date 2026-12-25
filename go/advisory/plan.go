// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Item is what the watch concluded about one component.
type Item struct {
	Component string `json:"component"`
	// Kind is "security" when the swap answers an advisory or a security release, "routine" when it is a new version or
	// a rebuilt image, and "" when there is no swap.
	Kind  string   `json:"kind"`
	Notes []string `json:"notes"`
	Swaps []Swap   `json:"swaps"`

	Report Report `json:"-"`
	Err    error  `json:"-"`
	code   int
}

// Exit is the item's code: the report's, or ExitRoutine when all it has is a routine swap.
func (it Item) Exit() int { return it.code }

// Plan is the result of one round over every component.
type Plan struct {
	Schema int    `json:"schema"`
	Items  []Item `json:"items"`
}

// PlanSchema is the version of the plan file.
const PlanSchema = 1

// Round are the inputs of one round.
type Round struct {
	Now     time.Time
	Routine bool // also look at new versions and rebuilt images
	Triaged map[string]string
	Lock    []LockEntry
	Files   map[string]string // repository files, for the pins outside the lockfile
}

// Watch goes over the components. A source that fails marks its own component and the round goes on: a registry that
// is down must not hide an advisory of another project.
func (c Client) Watch(ctx context.Context, comps []Component, r Round) Plan {
	p := Plan{Schema: PlanSchema}
	for _, comp := range comps {
		it := Item{Component: comp.Name}
		it.Err = c.watchOne(ctx, comp, r, &it)
		p.Items = append(p.Items, it)
	}
	return p
}

func (c Client) watchOne(ctx context.Context, comp Component, r Round, it *Item) error {
	entries := map[string]LockEntry{}
	for _, e := range r.Lock {
		entries[e.Name] = e
	}
	if comp.Repo == "" {
		if !r.Routine {
			it.Notes = append(it.Notes, "só o digest da tag é seguido; conferido na rodada de rotina")
			return nil
		}
		return c.rebuilt(ctx, comp, entries, it)
	}

	var pins []Pin
	var sums map[string]string
	if len(comp.Locks) == 0 {
		file := VersionsFile
		if comp.Name == "tetragon" {
			file = TetragonFile
		}
		pin, s, err := FilePin(comp.Name, r.Files[file])
		if err != nil {
			return err
		}
		pins, sums = []Pin{pin}, s
	}
	for _, n := range comp.Locks {
		e := entries[n]
		v, err := ParseVersion(e.Tag)
		if err != nil {
			return fmt.Errorf("advisory: %s: tag %q is not a fixed version", n, e.Tag)
		}
		pins = append(pins, Pin{Name: n, Tag: e.Tag, Digest: e.Digest, Version: v})
	}

	advs, err := c.FetchRepoAdvisories(ctx, comp.Repo)
	if err != nil {
		return err
	}
	if len(advs) == 0 && comp.NonEmpty {
		return errors.New("advisory: empty source (no advisory)")
	}
	if len(comp.Packages) > 0 {
		db, err := c.FetchPackageAdvisories(ctx, comp.Packages)
		if err != nil {
			return err
		}
		advs = Merge(advs, OnlyPackages(db, comp.Packages))
	}
	rels, err := c.FetchRepoReleases(ctx, comp.Repo)
	if err != nil {
		return err
	}
	if len(rels) == 0 {
		return errors.New("advisory: empty source (no release)")
	}

	it.Report = Assess(pins, nil, advs, rels, Options{Now: r.Now, SupportedLines: comp.Lines, Triaged: r.Triaged, Project: comp.Project})
	it.code = it.Report.Exit()
	to, rest := it.Report.Proposal()
	kind := "security"
	if to == nil && r.Routine {
		if n := Latest(pins[0].Version, rels, r.Now); n != nil {
			to, kind = &n.Version, "routine"
		}
	}
	if to == nil {
		if r.Routine && len(comp.Locks) > 0 && comp.NoSwap == "" {
			return c.rebuilt(ctx, comp, entries, it)
		}
		return nil
	}
	if comp.NoSwap != "" {
		it.Notes = append(it.Notes, fmt.Sprintf("sem troca automática para a %s: %s", to, comp.NoSwap))
		return nil
	}
	// Some projects publish the fix inside the line only for paying customers: the advisory names the version and the
	// image never comes. Then the version that clears everything is next.
	tries := []*Version{to}
	if rest && it.Report.Target != nil {
		tries = append(tries, it.Report.Target)
	}
	var errs []error
	for i, v := range tries {
		swaps, err := c.swapsTo(ctx, comp, pins, sums, entries, *v, rels)
		if err != nil {
			errs = append(errs, err) // the advisory is still in the report; the swap waits for the image to exist
			continue
		}
		if i > 0 {
			it.Notes = append(it.Notes, fmt.Sprintf("a %s, que corrige na mesma linha, não tem imagem pública", to))
		} else if rest {
			it.Notes = append(it.Notes, fmt.Sprintf("a %s não fecha tudo: há aviso corrigido só em linha mais nova, que pede avaliação própria", v))
		}
		if v.Line() != pins[0].Version.Line() {
			it.Notes = append(it.Notes, fmt.Sprintf("muda de linha (%s para %s): leia as notas de migração antes", pins[0].Version.Line(), v.Line()))
		}
		it.set(kind, swaps)
		return nil
	}
	return errors.Join(errs...)
}

func (c Client) swapsTo(ctx context.Context, comp Component, pins []Pin, sums map[string]string, entries map[string]LockEntry,
	to Version, rels []Release) ([]Swap, error) {
	if comp.Name == "tetragon" {
		rel := releaseOf(to, rels)
		if rel == nil {
			return nil, fmt.Errorf("advisory: tetragon %s: release not listed", to)
		}
		return TetragonSwaps(pins[0], sums, *rel)
	}
	var swaps []Swap
	for _, p := range pins {
		e := entries[p.Name]
		nt := NewTag(p.Tag, to)
		d, err := c.ResolveImage(ctx, e.Image, nt)
		if err != nil {
			return nil, err
		}
		swaps = append(swaps, Swap{Name: p.Name, Image: e.Image, OldTag: p.Tag, NewTag: nt, Old: e.Digest, New: d})
	}
	return swaps, nil
}

func (it *Item) set(kind string, swaps []Swap) {
	if len(swaps) == 0 {
		return
	}
	it.Kind, it.Swaps = kind, swaps
	if it.code == ExitOK {
		it.code = ExitRoutine
	}
}

func releaseOf(v Version, rels []Release) *Release {
	for i := range rels {
		if rels[i].Version == v && !rels[i].Prerelease {
			return &rels[i]
		}
	}
	return nil
}

func (c Client) rebuilt(ctx context.Context, comp Component, entries map[string]LockEntry, it *Item) error {
	var swaps []Swap
	var errs []error
	for _, n := range comp.Locks {
		e := entries[n]
		d, err := c.ResolveImage(ctx, e.Image, e.Tag)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if d != e.Digest {
			swaps = append(swaps, Swap{Name: n, Image: e.Image, OldTag: e.Tag, NewTag: e.Tag, Old: e.Digest, New: d})
		}
	}
	it.set("routine", swaps)
	return errors.Join(errs...)
}

// Exit is the round's code. Overdue and pending come before a failed source, so that an alarm is never hidden by a
// registry that is down; the failure still shows in the report.
func (p Plan) Exit() int {
	rank := map[int]int{ExitOK: 0, ExitRoutine: 1, ExitTriage: 2, ExitError: 3, ExitPending: 4, ExitOverdue: 5}
	code := ExitOK
	for _, it := range p.Items {
		for _, c := range []int{it.code, errCode(it.Err)} {
			if rank[c] > rank[code] {
				code = c
			}
		}
	}
	return code
}

func errCode(err error) int {
	if err != nil {
		return ExitError
	}
	return ExitOK
}

// JSON writes the plan with only the components that have a swap.
func (p Plan) JSON() ([]byte, error) {
	out := Plan{Schema: p.Schema, Items: []Item{}}
	for _, it := range p.Items {
		if len(it.Swaps) > 0 {
			if it.Notes == nil {
				it.Notes = []string{}
			}
			out.Items = append(out.Items, it)
		}
	}
	return json.MarshalIndent(out, "", "  ")
}

var (
	itemRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	hexRe  = regexp.MustCompile(`^(sha256:)?[0-9a-f]{64}$`)
)

// ParsePlan reads a plan back. The plan crosses jobs as a file, so every field that ends up in the repository is
// checked against the same forms as when it was written, and the component must be in the table.
func ParsePlan(text string, comps []Component) (Plan, error) {
	bad := func(what string) (Plan, error) { return Plan{}, fmt.Errorf("advisory: plan: %s", what) }
	if len(text) > MaxSource {
		return bad("too large")
	}
	o, err := jsonstrict.ParseObject(text)
	if err != nil {
		return bad("malformed")
	}
	if s, ok := o["schema"].(int64); !ok || s != PlanSchema {
		return bad("schema unknown")
	}
	items, ok := o["items"].([]any)
	if !ok {
		return bad("items missing")
	}
	known := map[string]map[string]bool{}
	for _, c := range comps {
		known[c.Name] = map[string]bool{}
		for _, n := range c.Locks {
			known[c.Name][n] = true
		}
		if c.Name == "tetragon" {
			known[c.Name] = map[string]bool{"tetragon-amd64": true, "tetragon-arm64": true}
		}
	}
	p := Plan{Schema: PlanSchema}
	for _, v := range items {
		io, ok := v.(map[string]any)
		if !ok {
			return bad("item not an object")
		}
		var it Item
		if it.Component, err = str(io, "component", true); err != nil || !itemRe.MatchString(it.Component) || known[it.Component] == nil {
			return bad("component unknown")
		}
		if it.Kind, err = str(io, "kind", true); err != nil || (it.Kind != "security" && it.Kind != "routine") {
			return bad("kind unknown")
		}
		notes, _ := io["notes"].([]any)
		for _, n := range notes {
			s, ok := n.(string)
			if !ok || strings.ContainsAny(s, "\r\n`") {
				return bad("note malformed")
			}
			it.Notes = append(it.Notes, s)
		}
		swaps, _ := io["swaps"].([]any)
		if len(swaps) == 0 {
			return bad("item without swap")
		}
		for _, sv := range swaps {
			so, ok := sv.(map[string]any)
			if !ok {
				return bad("swap not an object")
			}
			var s Swap
			for _, f := range []struct {
				k  string
				to *string
				re *regexp.Regexp
			}{{"name", &s.Name, itemRe}, {"old_tag", &s.OldTag, imageTagRe}, {"new_tag", &s.NewTag, imageTagRe}, {"old", &s.Old, hexRe}, {"new", &s.New, hexRe}} {
				if *f.to, err = str(so, f.k, true); err != nil || !f.re.MatchString(*f.to) {
					return bad("swap " + f.k + " malformed")
				}
			}
			if s.Image, err = str(so, "image", false); err != nil || (s.Image != "" && !imageRe.MatchString(s.Image)) {
				return bad("swap image malformed")
			}
			if !known[it.Component][s.Name] || (s.Image == "") != (it.Component == "tetragon") {
				return bad("swap does not belong to the component")
			}
			it.Swaps = append(it.Swaps, s)
		}
		p.Items = append(p.Items, it)
	}
	return p, nil
}
