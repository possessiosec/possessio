// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package schema

import (
	"errors"
	"fmt"
)

// Shape é a forma de um valor JSON. Para texto, MinLength/MaxLength são caracteres; para inteiro, dígitos; 0 é
// desconhecido. Stable é falso quando o campo apareceu com tipos diferentes. Enum só tem códigos categóricos.
type Shape struct {
	Type      FieldType
	Format    Format
	MinLength int
	MaxLength int
	Enum      []string
	Names     []string
	Props     map[string]*Shape
	Items     *Shape
	Nullable  bool
	Stable    bool
}

// Property devolve o campo do objeto (nil se não houver).
func (s *Shape) Property(name string) *Shape {
	if s == nil {
		return nil
	}
	return s.Props[name]
}

func (s *Shape) addProp(name string, c *Shape) {
	if s.Props == nil {
		s.Props = map[string]*Shape{}
	}
	if _, ok := s.Props[name]; !ok {
		s.Names = append(s.Names, name)
	}
	s.Props[name] = c
}

func (s *Shape) leaves(parentStable, onlyStable bool) int {
	ok := parentStable && s.Stable
	if s.Type == ObjectType && len(s.Names) > 0 {
		n := 0
		for _, k := range s.Names {
			n += s.Props[k].leaves(ok, onlyStable)
		}
		return n
	}
	if s.Type == Array && s.Items != nil {
		return s.Items.leaves(ok, onlyStable)
	}
	if !onlyStable || ok {
		return 1
	}
	return 0
}

func (s *Shape) toJSON() *Object {
	o := NewObject()
	o.Set("type", s.Type.String())
	o.Set("format", s.Format.String())
	o.Set("min", int64(s.MinLength))
	o.Set("max", int64(s.MaxLength))
	if len(s.Enum) > 0 {
		o.Set("enum", append([]string(nil), s.Enum...))
	}
	o.Set("nullable", s.Nullable)
	o.Set("stable", s.Stable)
	if len(s.Names) > 0 {
		p := NewObject()
		for _, k := range s.Names {
			p.Set(k, s.Props[k].toJSON())
		}
		o.Set("properties", p)
	}
	if s.Items != nil {
		o.Set("items", s.Items.toJSON())
	}
	return o
}

func shapeFromJSON(v any, depth int) (*Shape, error) {
	o, ok := v.(*Object)
	if !ok || depth > maxDepth {
		return nil, errors.New("shape must be an object")
	}
	t, ok1 := parseType(fmt.Sprint(o.Get("type")))
	f, ok2 := ParseFormat(fmt.Sprint(o.Get("format")))
	lo, ok3 := o.Get("min").(int64)
	hi, ok4 := o.Get("max").(int64)
	nb, ok5 := o.Get("nullable").(bool)
	st, ok6 := o.Get("stable").(bool)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return nil, errors.New("invalid shape")
	}
	s := &Shape{Type: t, Format: f, MinLength: int(lo), MaxLength: int(hi), Nullable: nb, Stable: st}
	if e, ok := o.Get("enum").([]any); ok {
		for _, x := range e {
			str, ok := x.(string)
			if !ok {
				return nil, errors.New("enum must be strings")
			}
			s.Enum = append(s.Enum, str)
		}
	}
	if p, ok := o.Get("properties").(*Object); ok {
		for _, k := range p.Keys {
			c, err := shapeFromJSON(p.Get(k), depth+1)
			if err != nil {
				return nil, err
			}
			s.addProp(k, c)
		}
	}
	if it := o.Get("items"); it != nil {
		c, err := shapeFromJSON(it, depth+1)
		if err != nil {
			return nil, err
		}
		s.Items = c
	}
	return s, nil
}

// Pagination é o estilo de paginação, deduzido só dos nomes das chaves.
type Pagination int

const (
	NoPagination Pagination = iota
	PagePagination
	CursorPagination
	LinkPagination
)

var pagNames = [...]string{"NONE", "PAGE", "CURSOR", "LINK"}

func (p Pagination) String() string { return pagNames[p] }

func parsePagination(s string) (Pagination, bool) {
	for i, n := range pagNames {
		if n == s {
			return Pagination(i), true
		}
	}
	return NoPagination, false
}

func paginationOf(names []string) Pagination {
	has := map[string]bool{}
	for _, n := range names {
		has[n] = true
	}
	switch {
	case has["next"] || has["nextCursor"] || has["next_cursor"] || has["cursor"]:
		return CursorPagination
	case has["page"] && (has["totalPages"] || has["total_pages"] || has["pageCount"] || has["pageSize"] || has["size"]):
		return PagePagination
	case has["links"] || has["_links"]:
		return LinkPagination
	}
	return NoPagination
}

// EndpointSchema é o esquema de um endpoint. Learned: amostras suficientes, ou veio do OpenAPI.
type EndpointSchema struct {
	Method, PathTemplate string
	Body                 *Shape
	Pagination           Pagination
	Samples              int
	Learned              bool
}

// Coverage alimenta o critério (a) do BK-V16.
type Coverage struct{ EndpointsObserved, EndpointsLearned, FieldsObserved, FieldsLearned int }

// LearnedSchema é o que a zona recebe para gerar respostas falsas.
type LearnedSchema struct{ Endpoints []*EndpointSchema }

// Endpoint procura pelo método e pelo modelo de caminho.
func (l *LearnedSchema) Endpoint(method, template string) (*EndpointSchema, bool) {
	for _, e := range l.Endpoints {
		if e.Method == method && e.PathTemplate == template {
			return e, true
		}
	}
	return nil, false
}

// Coverage conta endpoints e campos aprendidos.
func (l *LearnedSchema) Coverage() Coverage {
	var c Coverage
	c.EndpointsObserved = len(l.Endpoints)
	for _, e := range l.Endpoints {
		c.FieldsObserved += e.Body.leaves(true, false)
		if e.Learned {
			c.EndpointsLearned++
			c.FieldsLearned += e.Body.leaves(true, true)
		}
	}
	return c
}

// JSON serializa no formato "possessioDeceiveSchema": 1.
func (l *LearnedSchema) JSON() string {
	list := []any{}
	for _, e := range l.Endpoints {
		o := NewObject()
		o.Set("method", e.Method)
		o.Set("path", e.PathTemplate)
		o.Set("pagination", e.Pagination.String())
		o.Set("samples", int64(e.Samples))
		o.Set("learned", e.Learned)
		o.Set("body", e.Body.toJSON())
		list = append(list, o)
	}
	root := NewObject()
	root.Set("possessioDeceiveSchema", int64(1))
	root.Set("endpoints", list)
	return MustJSON(root)
}

// DiffersFrom detecta mudança de esquema da API real (BK-V17), ignorando contagens.
func (l *LearnedSchema) DiffersFrom(o *LearnedSchema) bool { return structure(l) != structure(o) }

func structure(l *LearnedSchema) string {
	root := NewObject()
	for _, e := range l.Endpoints {
		if e.Learned {
			root.Set(e.Method+" "+e.PathTemplate, []any{e.Pagination.String(), e.Body.toJSON()})
		}
	}
	return MustJSON(root)
}

// SchemaFromJSON lê o esquema serializado.
func SchemaFromJSON(b []byte) (*LearnedSchema, error) {
	v, err := ParseJSON(b)
	if err != nil {
		return nil, err
	}
	root, ok := v.(*Object)
	if !ok || root.Get("possessioDeceiveSchema") != int64(1) {
		return nil, errors.New("unknown schema version")
	}
	list, ok := root.Get("endpoints").([]any)
	if !ok {
		return nil, errors.New("endpoints missing")
	}
	out := &LearnedSchema{}
	for _, x := range list {
		o, ok := x.(*Object)
		if !ok {
			return nil, errors.New("endpoint must be an object")
		}
		body, err := shapeFromJSON(o.Get("body"), 0)
		if err != nil {
			return nil, err
		}
		m, _ := o.Get("method").(string)
		p, _ := o.Get("path").(string)
		pg, ok1 := parsePagination(fmt.Sprint(o.Get("pagination")))
		n, ok2 := o.Get("samples").(int64)
		ld, ok3 := o.Get("learned").(bool)
		if m == "" || p == "" || !ok1 || !ok2 || !ok3 {
			return nil, errors.New("invalid endpoint")
		}
		out.Endpoints = append(out.Endpoints, &EndpointSchema{Method: m, PathTemplate: p, Body: body, Pagination: pg, Samples: int(n), Learned: ld})
	}
	return out, nil
}
