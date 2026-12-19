// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"unicode/utf8"
)

// Kind é o tipo de um nó do esquema de saída.
type Kind int

const (
	KString Kind = iota
	KInt
	KNumber
	KBool
	KArray
	KObject
)

// Schema é o esquema fechado de uma resposta (BK-LLM31). O mesmo valor vira o JSON Schema mandado ao provedor
// (saída estruturada, strict) e confere a resposta lida com jsonstrict: todo objeto tem todos os campos
// obrigatórios e nenhum a mais, como o modo strict exige.
type Schema struct {
	Kind     Kind
	Desc     string
	MaxLen   int      // string: máximo de runas (0 = 1024)
	Enum     []string // string: valores aceitos
	Min, Max float64  // int e number
	Items    *Schema  // array
	MaxItems int      // array (0 = 64)
	Props    map[string]*Schema
}

// Str monta o esquema de texto; Enum, Int, Arr e Obj montam os outros.
func Str(maxLen int, desc string) *Schema { return &Schema{Kind: KString, MaxLen: maxLen, Desc: desc} }
func Enum(desc string, vals ...string) *Schema {
	return &Schema{Kind: KString, Enum: vals, Desc: desc}
}
func Int(min, max int, desc string) *Schema {
	return &Schema{Kind: KInt, Min: float64(min), Max: float64(max), Desc: desc}
}
func Arr(maxItems int, items *Schema) *Schema {
	return &Schema{Kind: KArray, Items: items, MaxItems: maxItems}
}
func Obj(props map[string]*Schema) *Schema { return &Schema{Kind: KObject, Props: props} }

func (s *Schema) keys() []string {
	ks := make([]string, 0, len(s.Props))
	for k := range s.Props {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// JSONSchema devolve o esquema no formato que a saída estruturada compatível com OpenAI aceita.
func (s *Schema) JSONSchema() map[string]any {
	m := map[string]any{}
	if s.Desc != "" {
		m["description"] = s.Desc
	}
	switch s.Kind {
	case KString:
		m["type"] = "string"
		if len(s.Enum) > 0 {
			m["enum"] = s.Enum
		}
	case KInt:
		m["type"] = "integer"
	case KNumber:
		m["type"] = "number"
	case KBool:
		m["type"] = "boolean"
	case KArray:
		m["type"] = "array"
		m["items"] = s.Items.JSONSchema()
	case KObject:
		m["type"] = "object"
		props := map[string]any{}
		for k, v := range s.Props {
			props[k] = v.JSONSchema()
		}
		m["properties"] = props
		m["required"] = s.keys()
		m["additionalProperties"] = false
	}
	return m
}

// ErrSchema é a resposta fora do esquema; o detalhe nunca traz o valor.
var ErrSchema = errors.New("advisor: resposta fora do esquema")

func bad(path string) error { return fmt.Errorf("%w: %s", ErrSchema, path) }

// Check confere um valor lido com jsonstrict contra o esquema.
func (s *Schema) Check(v any) error { return s.check(v, "$") }

func (s *Schema) check(v any, path string) error {
	switch s.Kind {
	case KString:
		str, ok := v.(string)
		if !ok {
			return bad(path)
		}
		max := s.MaxLen
		if max == 0 {
			max = 1024
		}
		if utf8.RuneCountInString(str) > max {
			return bad(path + " (tamanho)")
		}
		if len(s.Enum) > 0 {
			for _, e := range s.Enum {
				if e == str {
					return nil
				}
			}
			return bad(path + " (enum)")
		}
		return nil
	case KInt:
		n, ok := v.(int64)
		if !ok || float64(n) < s.Min || float64(n) > s.Max {
			return bad(path)
		}
		return nil
	case KNumber:
		var f float64
		switch x := v.(type) {
		case int64:
			f = float64(x)
		case float64:
			f = x
		default:
			return bad(path)
		}
		if math.IsNaN(f) || f < s.Min || f > s.Max {
			return bad(path)
		}
		return nil
	case KBool:
		if _, ok := v.(bool); !ok {
			return bad(path)
		}
		return nil
	case KArray:
		a, ok := v.([]any)
		if !ok {
			return bad(path)
		}
		max := s.MaxItems
		if max == 0 {
			max = 64
		}
		if len(a) > max {
			return bad(path + " (itens)")
		}
		for i, x := range a {
			if err := s.Items.check(x, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		return nil
	case KObject:
		o, ok := v.(map[string]any)
		if !ok || len(o) != len(s.Props) {
			return bad(path)
		}
		for k, sub := range s.Props {
			x, has := o[k]
			if !has {
				return bad(path + "." + k)
			}
			if err := sub.check(x, path+"."+k); err != nil {
				return err
			}
		}
		return nil
	}
	return bad(path)
}

// Helpers de leitura de valores já conferidos pelo esquema.
func gs(o map[string]any, k string) string { s, _ := o[k].(string); return s }
func gi(o map[string]any, k string) int {
	n, _ := o[k].(int64)
	if n < math.MinInt32 || n > math.MaxInt32 { // cabe em int em qualquer plataforma
		return 0
	}
	return int(n)
}
func ga(o map[string]any, k string) []map[string]any {
	a, _ := o[k].([]any)
	out := make([]map[string]any, 0, len(a))
	for _, x := range a {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
func gss(o map[string]any, k string) []string {
	a, _ := o[k].([]any)
	out := make([]string, 0, len(a))
	for _, x := range a {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
