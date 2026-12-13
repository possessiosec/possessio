// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package egress is possessio-egress: the per-account output guard (S-0038, spec/suite/egress.md). An Envoy
// ext_proc server after ext_authz reads the identity the gate verified and checks covered responses against
// relations every correct access policy satisfies: no other account's canary in a response to A (cross_account),
// no account canary without identity (credential_necessity), and declared JSON owner fields equal to A
// (owner_field). A fired relation is proof; a passing one proves nothing.
package egress

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Canary length bounds and alphabet (BK-QC21): alphanumeric only, so HTML, JSON and URL escaping never change it.
const (
	MinCanary = 16
	MaxCanary = 64
)

// Owners is the validated owners file (BK-QC20): canaries with their owners, aliases and privileged subjects.
type Owners struct {
	byValue    map[string][]string
	aliases    map[string]map[string]bool
	privileged map[string]bool
}

type ownersFile struct {
	Canaries []struct {
		Value  string   `json:"value"`
		Owners []string `json:"owners"`
	} `json:"canaries"`
	Aliases    map[string][]string `json:"aliases"`
	Privileged []string            `json:"privileged"`
}

func alnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func validCanary(v string) bool {
	if len(v) < MinCanary || len(v) > MaxCanary {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !alnum(v[i]) {
			return false
		}
	}
	return true
}

// ParseOwners validates the whole file and refuses it on any bad entry (BK-QC21): a value outside the alphabet or
// the length bounds, a value listed twice, an entry without owners, an empty subject, or unknown fields.
func ParseOwners(b []byte) (*Owners, error) {
	var f ownersFile
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return nil, fmt.Errorf("egress: owners file: %w", err)
	}
	if d.More() {
		return nil, errors.New("egress: owners file: trailing data")
	}
	o := &Owners{byValue: map[string][]string{}, aliases: map[string]map[string]bool{}, privileged: map[string]bool{}}
	for i, c := range f.Canaries {
		if !validCanary(c.Value) {
			return nil, fmt.Errorf("egress: canary %d: %d..%d characters of [A-Za-z0-9] only", i, MinCanary, MaxCanary)
		}
		if _, dup := o.byValue[c.Value]; dup {
			return nil, fmt.Errorf("egress: canary %d: value registered twice", i)
		}
		if len(c.Owners) == 0 {
			return nil, fmt.Errorf("egress: canary %d: no owner", i)
		}
		seen := map[string]bool{}
		for _, s := range c.Owners {
			if strings.TrimSpace(s) == "" || seen[s] {
				return nil, fmt.Errorf("egress: canary %d: empty or repeated owner", i)
			}
			seen[s] = true
		}
		o.byValue[c.Value] = append([]string(nil), c.Owners...)
	}
	for sub, ids := range f.Aliases {
		if strings.TrimSpace(sub) == "" {
			return nil, errors.New("egress: alias for an empty subject")
		}
		m := map[string]bool{}
		for _, id := range ids {
			if id == "" {
				return nil, fmt.Errorf("egress: empty alias for a subject")
			}
			m[id] = true
		}
		o.aliases[sub] = m
	}
	for _, s := range f.Privileged {
		if strings.TrimSpace(s) == "" {
			return nil, errors.New("egress: empty privileged subject")
		}
		o.privileged[s] = true
	}
	return o, nil
}

// Len is the number of canaries.
func (o *Owners) Len() int { return len(o.byValue) }

// owns: subject is one of the canary's owners.
func owns(owners []string, subject string) bool {
	for _, s := range owners {
		if s == subject {
			return true
		}
	}
	return false
}

// sameAccount: a record owner id names the subject, directly or through an alias (BK-QC25).
func (o *Owners) sameAccount(subject, id string) bool {
	return id == subject || o.aliases[subject][id]
}

// FindCanaries returns the owner lists of the canaries present in body as whole tokens (BK-QC22): the body is
// split on every byte outside [A-Za-z0-9]; only tokens within the length bounds are looked up. Linear in the body.
func (o *Owners) FindCanaries(body []byte) [][]string {
	if o == nil || len(o.byValue) == 0 {
		return nil
	}
	var out [][]string
	seen := map[string]bool{}
	i := 0
	for i < len(body) {
		if !alnum(body[i]) {
			i++
			continue
		}
		j := i
		for j < len(body) && alnum(body[j]) {
			j++
		}
		if n := j - i; n >= MinCanary && n <= MaxCanary {
			if owners, ok := o.byValue[string(body[i:j])]; ok && !seen[string(body[i:j])] {
				seen[string(body[i:j])] = true
				out = append(out, owners)
			}
		}
		i = j
	}
	return out
}

// NewCanary is a fresh value (BK-QC23): "pc" and 26 base32 characters (130 random bits), alphanumeric.
func NewCanary() (string, error) {
	b := make([]byte, 17)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
	return "pc" + s[:26], nil
}
