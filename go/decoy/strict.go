// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"fmt"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// The configuration is read with jsonstrict (duplicate members, trailing data and invalid UTF-8 refused) and
// mapped by hand: every member is known, typed and checked, and an unknown member is an error.

type obj struct {
	m    map[string]any
	path string
	used map[string]bool
}

func newObj(v any, path string) (*obj, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("decoy: config: %s must be an object", path)
	}
	return &obj{m: m, path: path, used: map[string]bool{}}, nil
}

func (o *obj) get(k string) (any, bool) {
	o.used[k] = true
	v, ok := o.m[k]
	return v, ok
}

func (o *obj) bad(k, want string) error {
	return fmt.Errorf("decoy: config: %s.%s must be %s", o.path, k, want)
}

func (o *obj) str(k string, dst *string) error {
	v, ok := o.get(k)
	if !ok {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		return o.bad(k, "a string")
	}
	*dst = s
	return nil
}

func (o *obj) num(k string, dst *int) error {
	v, ok := o.get(k)
	if !ok {
		return nil
	}
	n, ok := v.(int64)
	if !ok || n < 0 || n > 1<<30 {
		return o.bad(k, "a non-negative integer")
	}
	*dst = int(n)
	return nil
}

func (o *obj) flag(k string, dst *bool) error {
	v, ok := o.get(k)
	if !ok {
		return nil
	}
	b, ok := v.(bool)
	if !ok {
		return o.bad(k, "true or false")
	}
	*dst = b
	return nil
}

func (o *obj) strs(k string, dst *[]string) error {
	v, ok := o.get(k)
	if !ok {
		return nil
	}
	l, ok := v.([]any)
	if !ok {
		return o.bad(k, "a list of strings")
	}
	out := make([]string, 0, len(l))
	for _, x := range l {
		s, ok := x.(string)
		if !ok {
			return o.bad(k, "a list of strings")
		}
		out = append(out, s)
	}
	*dst = out
	return nil
}

func (o *obj) objs(k string, each func(*obj) error) error {
	v, ok := o.get(k)
	if !ok {
		return nil
	}
	l, ok := v.([]any)
	if !ok {
		return o.bad(k, "a list of objects")
	}
	for i, x := range l {
		c, err := newObj(x, fmt.Sprintf("%s.%s[%d]", o.path, k, i))
		if err != nil {
			return err
		}
		if err := each(c); err != nil {
			return err
		}
		if err := c.done(); err != nil {
			return err
		}
	}
	return nil
}

func (o *obj) sub(k string, each func(*obj) error) error {
	v, ok := o.get(k)
	if !ok {
		return nil
	}
	c, err := newObj(v, o.path+"."+k)
	if err != nil {
		return err
	}
	if err := each(c); err != nil {
		return err
	}
	return c.done()
}

func (o *obj) done() error {
	for k := range o.m {
		if !o.used[k] {
			return fmt.Errorf("decoy: config: unknown member %s.%s", o.path, k)
		}
	}
	return nil
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func decodeConfig(text string) (*Config, error) {
	m, err := jsonstrict.ParseObject(text)
	if err != nil {
		return nil, fmt.Errorf("decoy: config: %w", err)
	}
	o, _ := newObj(m, "config")
	var c Config
	var mode string
	var markAddr bool
	_, hasMark := m["mark_address"]
	err = firstErr(
		o.str("mode", &mode),
		o.objs("routes", func(r *obj) error {
			var x Route
			if err := firstErr(r.str("id", &x.ID), r.str("prefix", &x.Prefix), r.flag("no_fields", &x.NoFields),
				r.flag("shared_cache", &x.SharedCache)); err != nil {
				return err
			}
			c.Routes = append(c.Routes, x)
			return nil
		}),
		o.str("decoy_prefix", &c.DecoyPrefix),
		o.strs("real_paths", &c.RealPaths),
		o.strs("real_fields", &c.RealFields),
		o.sub("subject", func(s *obj) error {
			return firstErr(s.str("cookie", &c.Subject.Cookie), s.str("cert_header", &c.Subject.CertHeader),
				s.str("device_header", &c.Subject.DeviceHeader), s.str("address_header", &c.Subject.AddressHeader))
		}),
		o.num("max_bytes", &c.MaxBytes), o.num("max_depth", &c.MaxDepth), o.num("token_days", &c.TokenDays),
		o.num("field_days", &c.FieldDays), o.num("mark_minutes", &c.MarkMinutes), o.num("max_scan", &c.MaxScan),
		o.flag("mark_address", &markAddr),
		o.sub("vocabulary", func(v *obj) error {
			return firstErr(v.strs("segments", &c.Vocabulary.Segments), v.strs("fields", &c.Vocabulary.Fields),
				v.strs("credential_prefixes", &c.Vocabulary.CredentialPrefixes), v.strs("link_texts", &c.Vocabulary.LinkTexts))
		}),
		o.objs("exceptions", func(e *obj) error {
			var x Exception
			var until string
			if err := firstErr(e.str("cidr", &x.CIDR), e.str("device", &x.Device), e.str("owner", &x.Owner), e.str("until", &until)); err != nil {
				return err
			}
			if until != "" {
				t, err := time.Parse(time.RFC3339, until)
				if err != nil {
					return e.bad("until", "an RFC 3339 time")
				}
				x.Until = t
			}
			c.Exceptions = append(c.Exceptions, x)
			return nil
		}),
	)
	if err != nil {
		return nil, err
	}
	if err := o.done(); err != nil {
		return nil, err
	}
	c.Mode = Mode(mode)
	if hasMark {
		c.MarkAddress = &markAddr
	}
	return &c, nil
}

// ParseMode reads a mode file, {"mode":"enforce"}, with the same strict parser.
func ParseMode(b []byte) (Mode, error) {
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return "", fmt.Errorf("decoy: mode file: %w", err)
	}
	o, _ := newObj(m, "mode file")
	var s string
	if err := firstErr(o.str("mode", &s), o.done()); err != nil {
		return "", err
	}
	switch Mode(s) {
	case ModeOff, ModeObserve, ModeEnforce:
		return Mode(s), nil
	}
	return "", fmt.Errorf("decoy: mode %q: off, observe or enforce", s)
}
