// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Relation is a policy-independent relation a covered route checks (output-content.md §1).
type Relation string

const (
	CrossAccount    Relation = "cross_account"
	NoAnonymousData Relation = "credential_necessity" // spec name: credential necessity
	OwnerField      Relation = "owner_field"
)

// Mode of a relation family. There is no "off": a route that should not be checked is not listed.
type Mode string

const (
	ModeMonitor Mode = "monitor"
	ModeEnforce Mode = "enforce"
)

// Modes holds the mode of each family (BK-QC31): both start in monitor, and the operator promotes each one.
type Modes struct {
	Canary     Mode `json:"canary"`
	OwnerField Mode `json:"owner_field"`
}

// DefaultModes is the starting point of a new deployment (BK-QC31).
func DefaultModes() Modes { return Modes{Canary: ModeMonitor, OwnerField: ModeMonitor} }

// observing: nothing of this deployment blocks, so nothing it fails to read may block either (BK-QC15).
func (m Modes) observing() bool { return m.Canary != ModeEnforce && m.OwnerField != ModeEnforce }

// enforces: some relation of the route is in enforce, so its responses are held until the verdict (BK-QC13).
func (m Modes) enforces(r *Route) bool {
	return (m.Canary == ModeEnforce && (r.has(CrossAccount) || r.has(NoAnonymousData))) ||
		(m.OwnerField == ModeEnforce && r.has(OwnerField))
}

// ParseModes reads the mode file; a missing family keeps its default.
func ParseModes(b []byte) (Modes, error) {
	m := DefaultModes()
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return Modes{}, fmt.Errorf("egress: mode file: %w", err)
	}
	for _, x := range []Mode{m.Canary, m.OwnerField} {
		if x != ModeMonitor && x != ModeEnforce {
			return Modes{}, fmt.Errorf("egress: mode %q: only monitor or enforce", x)
		}
	}
	return m, nil
}

// Route is a covered route: a path prefix and the relations it checks.
type Route struct {
	ID           string     `json:"id"`
	Prefix       string     `json:"prefix"`
	Relations    []Relation `json:"relations"`
	OwnerFields  []string   `json:"owner_fields,omitempty"`
	PrivilegedOK bool       `json:"privileged_ok,omitempty"`
	paths        [][]step
}

func (r *Route) has(x Relation) bool {
	for _, y := range r.Relations {
		if y == x {
			return true
		}
	}
	return false
}

// Session is the legacy login binding (BK-QC12).
type Session struct {
	LoginPath       string `json:"login_path"`
	UserField       string `json:"user_field"`
	Cookie          string `json:"cookie"`
	SuccessLocation string `json:"success_location"`
	Lifetime        string `json:"lifetime,omitempty"`
	lifetime        time.Duration
}

// Context names the possessio-context the gate signs for this backend (BK-QC11).
type Context struct {
	Issuer   string `json:"issuer"`
	Audience string `json:"audience"`
	Origin   string `json:"origin,omitempty"` // public origin the gate signs in htu; default :scheme://:authority
}

// Config is the possessio-egress configuration.
type Config struct {
	Routes     []*Route `json:"routes"`
	Session    *Session `json:"session,omitempty"`
	Context    *Context `json:"context,omitempty"`
	MaxBody    int      `json:"max_body,omitempty"`
	Quarantine string   `json:"quarantine,omitempty"`
	quarantine time.Duration
}

// Defaults and bounds (BK-QC12, BK-QC15, BK-QC32).
const (
	DefaultMaxBody     = 1 << 20
	DefaultQuarantine  = 15 * time.Minute
	DefaultLifetime    = 8 * time.Hour
	MaxSessionLifetime = 24 * time.Hour
)

var (
	routeID    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	cookieName = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]{1,128}$`)
)

// ParseConfig reads and validates the configuration.
func ParseConfig(b []byte) (*Config, error) {
	var c Config
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return nil, fmt.Errorf("egress: config: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validate() error {
	if len(c.Routes) == 0 {
		return errors.New("egress: config: no covered route")
	}
	ids := map[string]bool{}
	for _, r := range c.Routes {
		if !routeID.MatchString(r.ID) || ids[r.ID] {
			return fmt.Errorf("egress: route id %q missing, invalid or repeated", r.ID)
		}
		ids[r.ID] = true
		if !strings.HasPrefix(r.Prefix, "/") {
			return fmt.Errorf("egress: route %s: prefix must start with /", r.ID)
		}
		if len(r.Relations) == 0 {
			return fmt.Errorf("egress: route %s: no relation", r.ID)
		}
		for _, x := range r.Relations {
			if x != CrossAccount && x != NoAnonymousData && x != OwnerField {
				return fmt.Errorf("egress: route %s: unknown relation %q", r.ID, x)
			}
		}
		if r.has(OwnerField) != (len(r.OwnerFields) > 0) {
			return fmt.Errorf("egress: route %s: owner_field needs owner_fields and the other way round", r.ID)
		}
		r.paths = nil
		for _, p := range r.OwnerFields {
			s, err := parsePath(p)
			if err != nil {
				return fmt.Errorf("egress: route %s: %w", r.ID, err)
			}
			r.paths = append(r.paths, s)
		}
	}
	if c.MaxBody == 0 {
		c.MaxBody = DefaultMaxBody
	}
	if c.MaxBody < 64<<10 || c.MaxBody > 16<<20 {
		return fmt.Errorf("egress: max_body %d outside 64 KiB..16 MiB", c.MaxBody)
	}
	c.quarantine = DefaultQuarantine
	if c.Quarantine != "" {
		q, err := time.ParseDuration(c.Quarantine)
		if err != nil || q < time.Minute || q > 24*time.Hour {
			return fmt.Errorf("egress: quarantine %q outside 1m..24h", c.Quarantine)
		}
		c.quarantine = q
	}
	if s := c.Session; s != nil {
		if !strings.HasPrefix(s.LoginPath, "/") || s.UserField == "" || !cookieName.MatchString(s.Cookie) || s.SuccessLocation == "" {
			return errors.New("egress: session needs login_path, user_field, cookie and success_location")
		}
		s.lifetime = DefaultLifetime
		if s.Lifetime != "" {
			l, err := time.ParseDuration(s.Lifetime)
			if err != nil || l < time.Minute || l > MaxSessionLifetime {
				return fmt.Errorf("egress: session lifetime %q outside 1m..24h", s.Lifetime)
			}
			s.lifetime = l
		}
	}
	if x := c.Context; x != nil {
		if x.Issuer == "" || x.Audience == "" {
			return errors.New("egress: context needs issuer and audience")
		}
		if x.Origin != "" && (!strings.HasPrefix(x.Origin, "https://") || strings.Count(x.Origin, "/") != 2) {
			return errors.New("egress: context origin must be https://host[:port] without a path")
		}
	}
	return nil
}

// route is the longest covered prefix of the path (query already removed).
func (c *Config) route(path string) *Route {
	var best *Route
	for _, r := range c.Routes {
		if strings.HasPrefix(path, r.Prefix) && (best == nil || len(r.Prefix) > len(best.Prefix)) {
			best = r
		}
	}
	return best
}
