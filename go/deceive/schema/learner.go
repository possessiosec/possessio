// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package schema

import (
	"regexp"
	"sort"
	"strconv"
	"sync"
	"unicode/utf8"
)

const (
	maxEnum        = 8
	enumMinSamples = 20
	enumMinEach    = 3
	maxEndpoints   = 2000
	maxProps       = 256
)

var reCode = regexp.MustCompile(`^[A-Za-z][A-Za-z_]{0,31}$`)

// Learner aprende a forma das respostas observadas em monitor (BK-V20). Do texto fica o formato e o tamanho;
// do número, a quantidade de dígitos. A única exceção são códigos categóricos (ACTIVE, BLOCKED): só letras e
// sublinhado, no máximo 8 distintos, cada um visto 3 vezes ou mais em 20 amostras ou mais.
type Learner struct {
	minSamples int
	mu         sync.Mutex
	keys       []string
	endpoints  map[string]*endpointAcc
}

type endpointAcc struct {
	method, template string
	body             *acc
	samples          int
}

// NewLearner cria o aprendiz; minSamples respostas tornam o endpoint aprendido.
func NewLearner(minSamples int) *Learner {
	if minSamples < 1 {
		minSamples = 1
	}
	return &Learner{minSamples: minSamples, endpoints: map[string]*endpointAcc{}}
}

// Observe observa uma resposta 2xx com corpo JSON; corpo que não é JSON estrito é ignorado.
func (l *Learner) Observe(method, path string, body []byte) {
	v, err := ParseJSON(body)
	if err != nil {
		return
	}
	t := Normalize(path)
	k := method + " " + t
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.endpoints[k]
	if !ok {
		if len(l.endpoints) >= maxEndpoints {
			return
		}
		e = &endpointAcc{method: method, template: t, body: newAcc()}
		l.endpoints[k] = e
		l.keys = append(l.keys, k)
	}
	e.samples++
	e.body.observe("", v)
}

// Snapshot devolve o esquema aprendido até agora.
func (l *Learner) Snapshot() *LearnedSchema {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := &LearnedSchema{}
	for _, k := range l.keys {
		e := l.endpoints[k]
		body := e.body.shape()
		out.Endpoints = append(out.Endpoints, &EndpointSchema{Method: e.method, PathTemplate: e.template, Body: body,
			Pagination: paginationOf(body.Names), Samples: e.samples, Learned: e.samples >= l.minSamples})
	}
	return out
}

type acc struct {
	types        map[FieldType]bool
	format       *Format
	min, max     int
	strings      int
	enumPossible bool
	codes        map[string]int
	names        []string
	props        map[string]*acc
	items        *acc
	nullable     bool
}

func newAcc() *acc {
	return &acc{types: map[FieldType]bool{}, min: int(^uint(0) >> 1), enumPossible: true, codes: map[string]int{}, props: map[string]*acc{}}
}

func (a *acc) length(n int) {
	if n < a.min {
		a.min = n
	}
	if n > a.max {
		a.max = n
	}
}

func (a *acc) observe(name string, v any) {
	switch x := v.(type) {
	case nil:
		a.nullable = true
	case string:
		a.types[String] = true
		f := Detect(name, x)
		m := merge(a.format, f)
		a.format = &m
		a.length(utf8.RuneCountInString(x))
		a.strings++
		if a.enumPossible {
			if f != None || !reCode.MatchString(x) {
				a.enumPossible = false
				a.codes = map[string]int{}
			} else {
				a.codes[x]++
				if len(a.codes) > maxEnum {
					a.enumPossible = false
					a.codes = map[string]int{}
				}
			}
		}
	case int64:
		a.types[Integer] = true
		if x < 0 {
			x = -x
		}
		a.length(len(strconv.FormatInt(x, 10)))
	case float64:
		a.types[Number] = true
	case bool:
		a.types[Boolean] = true
	case *Object:
		a.types[ObjectType] = true
		for _, k := range x.Keys {
			c, ok := a.props[k]
			if !ok {
				if len(a.props) >= maxProps {
					continue
				}
				c = newAcc()
				a.props[k] = c
				a.names = append(a.names, k)
			}
			c.observe(k, x.Get(k))
		}
	case []any:
		a.types[Array] = true
		for _, e := range x {
			if a.items == nil {
				a.items = newAcc()
			}
			a.items.observe(name, e)
		}
	}
}

func (a *acc) shape() *Shape {
	types := map[FieldType]bool{}
	for t := range a.types {
		types[t] = true
	}
	if len(types) == 0 {
		types[Null] = true
	}
	if types[Integer] && types[Number] {
		delete(types, Integer)
	}
	first := Null
	for t := String; t <= Null; t++ {
		if types[t] {
			first = t
			break
		}
	}
	s := &Shape{Type: first, Format: None, Nullable: a.nullable, Stable: len(types) == 1}
	if first == String && a.format != nil {
		s.Format = *a.format
	}
	for _, k := range a.names {
		s.addProp(k, a.props[k].shape())
	}
	if first == String && a.enumPossible && a.strings >= enumMinSamples && len(a.codes) > 0 {
		all := true
		for _, c := range a.codes {
			if c < enumMinEach {
				all = false
			}
		}
		if all {
			for c := range a.codes {
				s.Enum = append(s.Enum, c)
			}
			sort.Strings(s.Enum)
		}
	}
	if (first == String || first == Integer) && a.max > 0 {
		s.MinLength, s.MaxLength = a.min, a.max
	}
	if a.items != nil {
		s.Items = a.items.shape()
	}
	return s
}
