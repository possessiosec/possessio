// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ---- formatos (BK-G10): checam o texto inteiro, sem normalizar ----

var knownFormats = map[string]bool{"uuid": true, "date": true, "date-time": true, "cpf": true}

var (
	reUUID     = mustRegex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
	reDate     = mustRegex("[0-9]{4}-[0-9]{2}-[0-9]{2}")
	reDateTime = mustRegex("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})")
	reCPF      = mustRegex("[0-9]{11}|[0-9]{3}\\.[0-9]{3}\\.[0-9]{3}-[0-9]{2}")
)

func checkFormat(format, v string) bool {
	switch format {
	case "uuid":
		return reUUID.Matches(v)
	case "date":
		return reDate.Matches(v) && validDate(v)
	case "date-time":
		return reDateTime.Matches(v) && validDate(v[:10]) && validTimeOffset(v[11:])
	case "cpf":
		return reCPF.Matches(v) && cpfDigits(strings.NewReplacer(".", "", "-", "").Replace(v))
	}
	panic("formato desconhecido")
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// validDate é a data AAAA-MM-DD estrita: mês 1..12 e dia dentro do mês (gregoriano proléptico).
func validDate(v string) bool {
	y, m, d := atoi(v[0:4]), atoi(v[5:7]), atoi(v[8:10])
	if m < 1 || m > 12 || d < 1 {
		return false
	}
	days := []int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[m-1]
	if m == 2 && (y%4 == 0 && (y%100 != 0 || y%400 == 0)) {
		days = 29
	}
	return d <= days
}

// validTimeOffset confere HH:MM:SS[.f](Z|±HH:MM) como o OffsetDateTime.parse: sem segundo 60, deslocamento até 18 h.
func validTimeOffset(t string) bool {
	if atoi(t[0:2]) > 23 || atoi(t[3:5]) > 59 || atoi(t[6:8]) > 59 {
		return false
	}
	if strings.HasSuffix(t, "Z") {
		return true
	}
	o := t[len(t)-6:]
	oh, om := atoi(o[1:3]), atoi(o[4:6])
	return oh <= 18 && om <= 59 && oh*60+om <= 18*60
}

// cpfDigits confere os dígitos verificadores; sequência repetida é recusada.
func cpfDigits(d string) bool {
	same := true
	for i := 1; i < len(d); i++ {
		if d[i] != d[0] {
			same = false
		}
	}
	if same {
		return false
	}
	for pos := 9; pos <= 10; pos++ {
		sum := 0
		for k := 0; k < pos; k++ {
			sum += int(d[k]-'0') * (pos + 1 - k)
		}
		dv := (sum * 10) % 11
		if dv == 10 {
			dv = 0
		}
		if dv != int(d[pos]-'0') {
			return false
		}
	}
	return true
}

// ---- schema ----

// Kind é o tipo de um campo.
type Kind int

const (
	KindObject Kind = iota
	KindArray
	KindString
	KindInteger
	KindNumber
	KindBoolean
)

var kindNames = []string{"OBJECT", "ARRAY", "STRING", "INTEGER", "NUMBER", "BOOLEAN"}

func (k Kind) String() string { return kindNames[k] }

var schemaKeys = map[string]bool{"type": true, "nullable": true, "min_length": true, "max_length": true, "pattern": true,
	"format": true, "enum": true, "minimum": true, "maximum": true, "items": true, "min_items": true, "max_items": true,
	"properties": true, "required": true, "additional_fields": true, "max_fields": true}

// Schema é a restrição de um campo na forma intermediária (BK-G10). Imutável depois de compilado.
type Schema struct {
	Kind                 Kind
	Nullable             bool
	MinLength, MaxLength *int
	Pattern              *LinearRegex
	Format               string
	Enum                 []string
	Minimum, Maximum     *Decimal
	Items                *Schema
	MinItems, MaxItems   *int
	Props                map[string]*Schema
	PropOrder            []string
	Required             []string
	AdditionalAllowed    bool
	MaxFields            *int
}

func (s *Schema) requires(name string) bool {
	for _, r := range s.Required {
		if r == name {
			return true
		}
	}
	return false
}

func compileSchema(node any, where string, errs *[]string, costBudget int64, lengthBound int) *Schema {
	add := func(f string, a ...any) { *errs = append(*errs, where+": "+fmt.Sprintf(f, a...)) }
	m, ok := node.(*Object)
	if !ok {
		add("schema must be an object")
		return nil
	}
	if m.Has("cel") {
		add("cel predicates are not supported by this guard version (BK-G11)")
		return nil
	}
	for _, k := range m.Keys {
		if !schemaKeys[k] {
			add("unknown key %s", k)
		}
	}
	kind := -1
	tn := strings.ToUpper(javaString(m.Get("type")))
	for i, n := range kindNames {
		if n == tn {
			kind = i
		}
	}
	if kind < 0 {
		add("bad type")
		return nil
	}
	s := &Schema{Kind: Kind(kind)}
	s.Nullable = boolKey(m, "nullable", false, where, errs)
	s.MinLength, s.MaxLength = natKey(m, "min_length", where, errs), natKey(m, "max_length", where, errs)
	s.MinItems, s.MaxItems = natKey(m, "min_items", where, errs), natKey(m, "max_items", where, errs)
	s.MaxFields = natKey(m, "max_fields", where, errs)
	if s.MinLength != nil && s.MaxLength != nil && *s.MinLength > *s.MaxLength {
		add("min_length > max_length")
	}
	if s.MinItems != nil && s.MaxItems != nil && *s.MinItems > *s.MaxItems {
		add("min_items > max_items")
	}
	s.Minimum, s.Maximum = numKey(m, "minimum", where, errs), numKey(m, "maximum", where, errs)
	if s.Minimum != nil && s.Maximum != nil && s.Minimum.Cmp(s.Maximum) > 0 {
		add("minimum > maximum")
	}
	if m.Has("pattern") {
		if p, ok := m.Get("pattern").(string); !ok {
			add("pattern must be a string")
		} else if re, err := CompileRegex(p); err != nil {
			add("%s", err.Error())
		} else {
			s.Pattern = re
			ln := int64(lengthBound)
			if s.MaxLength != nil {
				ln = int64(*s.MaxLength)
			}
			if ln < 1 {
				ln = 1
			}
			if cost := int64(re.States()) * ln; cost > costBudget {
				add("pattern cost %d exceeds the route budget %d", cost, costBudget)
			}
		}
	}
	if m.Has("format") {
		if f, ok := m.Get("format").(string); !ok || !knownFormats[f] {
			add("unknown format")
		} else {
			s.Format = f
		}
	}
	if m.Has("enum") {
		l, ok := m.Get("enum").([]any)
		if !ok || len(l) == 0 {
			add("enum must be a non-empty list")
		} else {
			vs := []string{}
			for _, o := range l {
				str, ok := o.(string)
				if !ok {
					add("enum values must be strings")
					break
				}
				for _, x := range vs {
					if x == str {
						add("duplicate enum value")
					}
				}
				vs = append(vs, str)
			}
			s.Enum = vs
		}
	}
	switch s.Kind {
	case KindArray:
		if !m.Has("items") {
			add("array needs items")
		} else {
			s.Items = compileSchema(m.Get("items"), where+"/items", errs, costBudget, lengthBound)
		}
	case KindObject:
		s.Props = map[string]*Schema{}
		pr := any(newObject())
		if m.Has("properties") {
			pr = m.Get("properties")
		}
		if pm, ok := pr.(*Object); !ok {
			add("properties must be an object")
		} else {
			for _, k := range pm.Keys {
				if c := compileSchema(pm.M[k], where+"/"+k, errs, costBudget, lengthBound); c != nil {
					s.Props[k] = c
					s.PropOrder = append(s.PropOrder, k)
				}
			}
		}
		rq := any([]any{})
		if m.Has("required") {
			rq = m.Get("required")
		}
		if rl, ok := rq.([]any); !ok {
			add("required must be a list")
		} else {
			for _, o := range rl {
				str, ok := o.(string)
				if !ok || s.Props[str] == nil {
					add("required names an undeclared field")
				} else if !s.requires(str) {
					s.Required = append(s.Required, str)
				}
			}
		}
		af := any("deny")
		if m.Has("additional_fields") {
			af = m.Get("additional_fields")
		}
		if af == "allow" {
			s.AdditionalAllowed = true
		} else if af != "deny" {
			add("additional_fields must be deny or allow")
		}
	}
	checkApplicable(s.Kind, m, where, errs)
	return s
}

func checkApplicable(kind Kind, m *Object, where string, errs *[]string) {
	allowed := map[string]bool{"type": true, "nullable": true}
	var extra []string
	switch kind {
	case KindString:
		extra = []string{"min_length", "max_length", "pattern", "format", "enum"}
	case KindInteger, KindNumber:
		extra = []string{"minimum", "maximum"}
	case KindArray:
		extra = []string{"items", "min_items", "max_items"}
	case KindObject:
		extra = []string{"properties", "required", "additional_fields", "max_fields"}
	}
	for _, k := range extra {
		allowed[k] = true
	}
	for _, k := range m.Keys {
		if schemaKeys[k] && !allowed[k] {
			*errs = append(*errs, where+": "+k+" does not apply to "+kind.String())
		}
	}
}

func boolKey(m *Object, k string, def bool, where string, errs *[]string) bool {
	v := m.Get(k)
	if v == nil {
		return def
	}
	b, ok := v.(bool)
	if !ok {
		*errs = append(*errs, where+": "+k+" must be boolean")
		return def
	}
	return b
}

func natKey(m *Object, k string, where string, errs *[]string) *int {
	v := m.Get(k)
	if v == nil {
		return nil
	}
	l, ok := v.(int64)
	if !ok || l < 0 || l > 2147483647 {
		*errs = append(*errs, where+": "+k+" must be a natural number")
		return nil
	}
	n := int(l)
	return &n
}

func numKey(m *Object, k string, where string, errs *[]string) *Decimal {
	v := m.Get(k)
	if v == nil {
		return nil
	}
	if d := toDecimal(v); d != nil {
		return d
	}
	*errs = append(*errs, where+": "+k+" must be a number")
	return nil
}

// ---- validação ----

func (s *Schema) validate(v any, path string) *Violation {
	if v == nil {
		if s.Nullable {
			return nil
		}
		return contractV("null", path)
	}
	switch s.Kind {
	case KindObject:
		m, ok := v.(*Object)
		if !ok {
			return contractV("type", path)
		}
		if s.MaxFields != nil && m.Len() > *s.MaxFields {
			return contractV("max_fields", path)
		}
		for _, k := range m.Keys {
			if s.Props[k] == nil && !s.AdditionalAllowed {
				return contractV("additional_field", path)
			}
		}
		for _, r := range s.Required {
			if !m.Has(r) {
				return contractV("required", child(path, r))
			}
		}
		for _, k := range s.PropOrder {
			if !m.Has(k) {
				continue
			}
			if x := s.Props[k].validate(m.M[k], child(path, k)); x != nil {
				return x
			}
		}
		return nil
	case KindArray:
		l, ok := v.([]any)
		if !ok {
			return contractV("type", path)
		}
		if s.MaxItems != nil && len(l) > *s.MaxItems {
			return contractV("max_items", path)
		}
		if s.MinItems != nil && len(l) < *s.MinItems {
			return contractV("min_items", path)
		}
		for k, e := range l {
			if x := s.Items.validate(e, child(path, strconv.Itoa(k))); x != nil {
				return x
			}
		}
		return nil
	case KindString:
		str, ok := v.(string)
		if !ok {
			return contractV("type", path)
		}
		return s.text(str, path)
	case KindInteger:
		l, ok := v.(int64)
		if !ok {
			return contractV("type", path)
		}
		return s.rangeCheck(decimalOf(l), path)
	case KindNumber:
		if d := toDecimal(v); d != nil {
			return s.rangeCheck(d, path)
		}
		return contractV("type", path)
	case KindBoolean:
		if _, ok := v.(bool); ok {
			return nil
		}
		return contractV("type", path)
	}
	panic("tipo")
}

var (
	reIntText = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,15})$`)
	reNumText = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,15})(\.[0-9]{1,16})?$`)
)

// validateText valida um valor que chegou como texto (caminho, query, formulário) contra um schema escalar.
func (s *Schema) validateText(str, path string) *Violation {
	switch s.Kind {
	case KindString:
		return s.text(str, path)
	case KindInteger:
		if !reIntText.MatchString(str) {
			return contractV("type", path)
		}
		l, _ := strconv.ParseInt(str, 10, 64)
		if l > MaxSafe || l < -MaxSafe {
			return contractV("type", path)
		}
		return s.rangeCheck(decimalOf(l), path)
	case KindNumber:
		if !reNumText.MatchString(str) {
			return contractV("type", path)
		}
		v, err := parseJSON([]byte(str), 0, true)
		if err != nil {
			return contractV("type", path)
		}
		return s.rangeCheck(toDecimal(v), path)
	case KindBoolean:
		if str == "true" || str == "false" {
			return nil
		}
		return contractV("type", path)
	}
	return contractV("type", path)
}

func (s *Schema) text(str, path string) *Violation {
	n := utf8.RuneCountInString(str)
	if s.MaxLength != nil && n > *s.MaxLength {
		return contractV("max_length", path)
	}
	if s.MinLength != nil && n < *s.MinLength {
		return contractV("min_length", path)
	}
	if s.Enum != nil && !contains(s.Enum, str) {
		return contractV("enum", path)
	}
	if s.Format != "" && !checkFormat(s.Format, str) {
		return contractV("format", path)
	}
	if s.Pattern != nil && !s.Pattern.Matches(str) {
		return contractV("pattern", path)
	}
	return nil
}

func (s *Schema) rangeCheck(d *Decimal, path string) *Violation {
	if s.Minimum != nil && d.Cmp(s.Minimum) < 0 {
		return contractV("range", path)
	}
	if s.Maximum != nil && d.Cmp(s.Maximum) > 0 {
		return contractV("range", path)
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func child(path, name string) string {
	esc := strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
	if path == "/" {
		path = ""
	}
	return path + "/" + esc
}
