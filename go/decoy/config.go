// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Mode of the engine. Enforce is the default (maintainer's decision): a person or a legitimate
// application never touches a decoy, so a trip is diverted from the first one. Observe inserts, recognizes and
// logs without diverting, for a route the operator wants to watch first.
type Mode string

const (
	ModeOff     Mode = "off"
	ModeObserve Mode = "observe"
	ModeEnforce Mode = "enforce"
)

// Route is a path prefix where the operator turned insertion on (BK-Y10). Routes must be behind the gate
// (BK-Y28): the engine also needs a subject before it inserts anything.
type Route struct {
	ID          string `json:"id"`
	Prefix      string `json:"prefix"`
	NoFields    bool   `json:"no_fields"`    // leave the hidden field out of this route's forms
	SharedCache bool   `json:"shared_cache"` // pages kept in a shared cache: never inserted into (BK-Y16)
}

// Subject names where the engine reads who a page is served to.
type Subject struct {
	Cookie        string `json:"cookie"`         // legacy session cookie
	CertHeader    string `json:"cert_header"`    // client certificate fingerprint set by Envoy
	DeviceHeader  string `json:"device_header"`  // device id, when something before the engine sets it
	AddressHeader string `json:"address_header"` // default x-forwarded-for (its last entry)
}

// Config is the possessio-decoy configuration.
type Config struct {
	Mode        Mode        `json:"mode"`
	Routes      []Route     `json:"routes"`
	DecoyPrefix string      `json:"decoy_prefix"` // decoy paths live under it; default "/"
	RealPaths   []string    `json:"real_paths"`   // prefixes the application serves: no decoy path under them
	RealFields  []string    `json:"real_fields"`  // field names the application uses
	Subject     Subject     `json:"subject"`
	MaxBytes    int         `json:"max_bytes"`
	MaxDepth    int         `json:"max_depth"`
	TokenDays   int         `json:"token_days"`   // how old a decoy token still trips; default 30
	FieldDays   int         `json:"field_days"`   // how old a decoy field still trips; default 3
	MarkMinutes int         `json:"mark_minutes"` // how long a subject stays marked; default 60
	MarkAddress *bool       `json:"mark_address"` // mark the address too (BK-Y26); default true
	MaxScan     int         `json:"max_scan"`     // request body bytes scanned for tokens; default 64 KiB
	Vocabulary  Vocabulary  `json:"vocabulary"`
	Exceptions  []Exception `json:"exceptions"`
}

var (
	routeIDRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	cookieRe   = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]{1,128}$`)
	headerRe   = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	pathPrefRe = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,127}$`)
)

// ParseConfig reads and validates the configuration; unknown fields are refused.
func ParseConfig(b []byte) (*Config, error) {
	c, err := decodeConfig(string(b))
	if err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) validate() error {
	switch c.Mode {
	case "":
		c.Mode = ModeEnforce
	case ModeOff, ModeObserve, ModeEnforce:
	default:
		return fmt.Errorf("decoy: mode %q: off, observe or enforce", c.Mode)
	}
	if len(c.Routes) == 0 {
		return errors.New("decoy: config: no route with insertion")
	}
	ids := map[string]bool{}
	for _, r := range c.Routes {
		if !routeIDRe.MatchString(r.ID) || ids[r.ID] {
			return fmt.Errorf("decoy: route id %q missing, invalid or repeated", r.ID)
		}
		ids[r.ID] = true
		if !pathPrefRe.MatchString(r.Prefix) {
			return fmt.Errorf("decoy: route %s: prefix %q must be a plain path", r.ID, r.Prefix)
		}
	}
	if c.DecoyPrefix == "" {
		c.DecoyPrefix = "/"
	}
	if !pathPrefRe.MatchString(c.DecoyPrefix) || !strings.HasSuffix(c.DecoyPrefix, "/") {
		return fmt.Errorf("decoy: decoy_prefix %q must be a plain path ending in /", c.DecoyPrefix)
	}
	for _, p := range c.RealPaths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("decoy: real path %q must start with /", p)
		}
	}
	s := &c.Subject
	if s.Cookie == "" && s.CertHeader == "" && s.DeviceHeader == "" {
		return errors.New("decoy: subject needs a cookie, a certificate header or a device header (BK-Y28)")
	}
	if s.Cookie != "" && !cookieRe.MatchString(s.Cookie) {
		return fmt.Errorf("decoy: cookie name %q invalid", s.Cookie)
	}
	if s.AddressHeader == "" {
		s.AddressHeader = "x-forwarded-for"
	}
	for _, h := range []*string{&s.CertHeader, &s.DeviceHeader, &s.AddressHeader} {
		*h = strings.ToLower(*h)
		if *h != "" && !headerRe.MatchString(*h) {
			return fmt.Errorf("decoy: header name %q invalid", *h)
		}
	}
	def := func(v *int, d, max int, name string) error {
		if *v == 0 {
			*v = d
		}
		if *v < 1 || *v > max {
			return fmt.Errorf("decoy: %s out of range 1..%d", name, max)
		}
		return nil
	}
	for _, x := range []struct {
		v      *int
		d, max int
		name   string
	}{{&c.MaxBytes, DefaultMaxBytes, 16 << 20, "max_bytes"}, {&c.MaxDepth, DefaultMaxDepth, 4096, "max_depth"},
		{&c.TokenDays, 30, 365, "token_days"}, {&c.FieldDays, 3, 30, "field_days"},
		{&c.MarkMinutes, 60, 7 * 24 * 60, "mark_minutes"}, {&c.MaxScan, 64 << 10, 1 << 20, "max_scan"}} {
		if err := def(x.v, x.d, x.max, x.name); err != nil {
			return err
		}
	}
	if c.MarkAddress == nil {
		t := true
		c.MarkAddress = &t
	}
	v, ok := c.Vocabulary.withDefaults()
	if !ok {
		return errors.New("decoy: vocabulary: a word has characters that would need escaping")
	}
	c.Vocabulary = v
	for i := range c.Exceptions {
		if !c.Exceptions[i].parse() {
			return fmt.Errorf("decoy: exception %d needs one of cidr or device, an owner and an expiry", i)
		}
	}
	return nil
}

func (c *Config) route(path string) *Route {
	var best *Route
	for i := range c.Routes {
		r := &c.Routes[i]
		if strings.HasPrefix(path, r.Prefix) && (best == nil || len(r.Prefix) > len(best.Prefix)) {
			best = r
		}
	}
	return best
}

func (c *Config) isReal(p string) bool {
	for _, r := range c.RealPaths {
		if strings.HasPrefix(p, r) {
			return true
		}
	}
	return false
}
