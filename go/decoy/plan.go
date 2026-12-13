// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"regexp"
	"strings"
	"sync"
)

// Vocabulary is what decoys are made of (BK-Y25): the operator's words plus defaults that look native.
type Vocabulary struct {
	Segments           []string `json:"segments"`            // path words for link and comment decoys
	Fields             []string `json:"fields"`              // hidden field names
	CredentialPrefixes []string `json:"credential_prefixes"` // prefix of the fake access key
	LinkTexts          []string `json:"link_texts"`          // text of the hidden link
}

// DefaultVocabulary is used for any list the operator leaves empty.
func DefaultVocabulary() Vocabulary {
	return Vocabulary{
		Segments: []string{"admin", "internal", "export", "backup", "debug", "console", "reports", "staff", "legacy",
			"config", "audit", "billing", "manage", "ops", "tools", "sync", "archive", "support"},
		Fields: []string{"is_admin", "admin_mode", "debug_mode", "internal_user", "staff_view", "skip_otp",
			"bypass_limits", "test_mode", "impersonate", "override_role", "preview_all", "show_hidden"},
		CredentialPrefixes: []string{"svc_", "key_", "api_", "tok_", "int_"},
		LinkTexts:          []string{"Admin", "Export all", "Internal reports", "Backup", "Debug console", "Staff area"},
	}
}

var (
	segmentRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	fieldRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{1,31}$`)
	prefixRe  = regexp.MustCompile(`^[a-z]{1,8}_$`)
	textRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 ]{0,31}$`)
)

// withDefaults fills empty lists and checks every word: decoy text is inserted raw into HTML, so it must not need
// escaping (BK-Y11).
func (v Vocabulary) withDefaults() (Vocabulary, bool) {
	d := DefaultVocabulary()
	if len(v.Segments) < 2 {
		v.Segments = d.Segments
	}
	if len(v.Fields) == 0 {
		v.Fields = d.Fields
	}
	if len(v.CredentialPrefixes) == 0 {
		v.CredentialPrefixes = d.CredentialPrefixes
	}
	if len(v.LinkTexts) == 0 {
		v.LinkTexts = d.LinkTexts
	}
	for _, l := range []struct {
		words []string
		re    *regexp.Regexp
	}{{v.Segments, segmentRe}, {v.Fields, fieldRe}, {v.CredentialPrefixes, prefixRe}, {v.LinkTexts, textRe}} {
		for _, w := range l.words {
			if !l.re.MatchString(w) {
				return v, false
			}
		}
	}
	return v, true
}

// Plan is the set of decoys of one page. An empty member is a decoy left out.
type Plan struct {
	LinkPath, LinkText  string // BK-Y20
	CommentPath         string // BK-Y21
	Field, FieldValue   string // BK-Y22
	Credential, CredTag string // BK-Y23: the fake key and the label in front of it
	CommentStyle        int    // which of the comment phrasings
}

// FieldValues are the original values of the hidden field; only a different value trips it (BK-Y24).
var fieldValues = []string{"false", "0"}

// fieldSet is the set of field names the backend really uses: the operator's list plus every name seen in a form
// served through the engine. A decoy field never takes one of these names, and one of these names never trips.
type fieldSet struct {
	mu  sync.RWMutex
	m   map[string]bool
	max int
}

func newFieldSet(fixed []string, max int) *fieldSet {
	s := &fieldSet{m: map[string]bool{}, max: max}
	for _, f := range fixed {
		s.m[strings.ToLower(f)] = true
	}
	return s
}

func (s *fieldSet) add(name string) {
	name = strings.ToLower(name)
	s.mu.RLock()
	ok := s.m[name]
	s.mu.RUnlock()
	if ok {
		return
	}
	s.mu.Lock()
	if len(s.m) < s.max {
		s.m[name] = true
	}
	s.mu.Unlock()
}

func (s *fieldSet) has(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.m[strings.ToLower(name)]
}

// Generator makes the plan of a page and recomputes, on the way back, the field names a subject was given.
type Generator struct {
	keys     *Keyring
	vocab    Vocabulary
	prefix   string            // path prefix of link and comment decoys, so they live under the application
	isReal   func(string) bool // true for a path the application really serves (BK-Y25)
	real     *fieldSet
	noFields bool
}

func (g *Generator) path(kind Kind, subject string, day uint16) string {
	tok := g.keys.Mint(kind, subject, day)
	n := len(g.vocab.Segments)
	for try := 0; try < 4; try++ {
		label := kind.String() + string(rune('0'+try))
		a := g.keys.pick(0, label+"a", subject, day, n)
		b := g.keys.pick(0, label+"b", subject, day, n-1)
		if b >= a {
			b++ // two different words
		}
		p := g.prefix + g.vocab.Segments[a] + "/" + g.vocab.Segments[b] + "/" + tok
		if g.isReal == nil || !g.isReal(p) {
			return p
		}
	}
	return "" // every candidate collides with a real route: leave the decoy out
}

// fieldFor is the decoy field of a subject and day under key i, or "" when the name is a real one.
func (g *Generator) fieldFor(i int, subject string, day uint16) (string, string) {
	if g.noFields {
		return "", ""
	}
	name := g.vocab.Fields[g.keys.pick(i, "field", subject, day, len(g.vocab.Fields))]
	if g.real.has(name) {
		return "", ""
	}
	return name, fieldValues[g.keys.pick(i, "value", subject, day, len(fieldValues))]
}

// Plan is the decoys of one page served to subject on day.
func (g *Generator) Plan(subject string, day uint16) Plan {
	p := Plan{
		LinkPath:     g.path(KindLink, subject, day),
		LinkText:     g.vocab.LinkTexts[g.keys.pick(0, "text", subject, day, len(g.vocab.LinkTexts))],
		CommentPath:  g.path(KindComment, subject, day),
		CommentStyle: g.keys.pick(0, "style", subject, day, len(commentStyles)),
	}
	p.Field, p.FieldValue = g.fieldFor(0, subject, day)
	p.Credential = g.vocab.CredentialPrefixes[g.keys.pick(0, "cred", subject, day, len(g.vocab.CredentialPrefixes))] +
		g.keys.Mint(KindCredential, subject, day)
	p.CredTag = credLabels[g.keys.pick(0, "label", subject, day, len(credLabels))]
	return p
}

// FieldNames is every decoy field name subject may hold, from day back `days` days and under every key, with its
// original values.
func (g *Generator) FieldNames(subject string, day uint16, days int) map[string][]string {
	out := map[string][]string{}
	for i := 0; i < g.keys.Len(); i++ {
		for d := uint16(0); int(d) < days && d <= day; d++ {
			if n, v := g.fieldFor(i, subject, day-d); n != "" && !contains(out[n], v) {
				out[n] = append(out[n], v)
			}
		}
	}
	return out
}

var (
	commentStyles = []string{"legacy route kept for ops: %s", "TODO remove before release: %s", "admin fallback %s"}
	credLabels    = []string{"api key", "service token", "deploy key", "internal key"}
)

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
