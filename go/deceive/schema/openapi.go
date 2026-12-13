// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package schema

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

var reFixedDigits = regexp.MustCompile(`^\^?(?:\[0-9\]|\\d)(?:\{(\d+)(?:,(\d+))?\}|\+)\$?$`)

// LoadOpenAPI lê um documento OpenAPI 3 em JSON (BK-V20): respostas 200/201 application/json.
func LoadOpenAPI(b []byte) (*LearnedSchema, error) {
	v, err := ParseJSON(b)
	if err != nil {
		return nil, err
	}
	doc, ok := v.(*Object)
	if !ok {
		return nil, errors.New("OpenAPI document must be an object")
	}
	out := &LearnedSchema{}
	paths, _ := doc.Get("paths").(*Object)
	if paths == nil {
		return out, nil
	}
	for _, p := range paths.Keys {
		ops, _ := paths.Get(p).(*Object)
		if ops == nil {
			continue
		}
		for _, m := range []string{"get", "post", "put", "patch", "delete"} {
			op, _ := ops.Get(m).(*Object)
			if op == nil {
				continue
			}
			sc := responseSchema(op)
			if sc == nil {
				continue
			}
			body := oaShape(doc, sc, "", 0)
			out.Endpoints = append(out.Endpoints, &EndpointSchema{Method: strings.ToUpper(m), PathTemplate: Normalize(p), Body: body,
				Pagination: paginationOf(body.Names), Learned: true})
		}
	}
	return out, nil
}

func responseSchema(op *Object) any {
	resp, _ := op.Get("responses").(*Object)
	if resp == nil {
		return nil
	}
	for _, code := range []string{"200", "201"} {
		r, _ := resp.Get(code).(*Object)
		if r == nil {
			continue
		}
		content, _ := r.Get("content").(*Object)
		if content == nil {
			continue
		}
		if j, ok := content.Get("application/json").(*Object); ok {
			return j.Get("schema")
		}
	}
	return nil
}

func oaShape(doc *Object, node any, name string, depth int) *Shape {
	s, ok := node.(*Object)
	if depth > 32 || !ok {
		return &Shape{Type: Null, Stable: true}
	}
	if ref, ok := s.Get("$ref").(string); ok {
		return oaShape(doc, resolve(doc, ref), name, depth+1)
	}
	typ, _ := s.Get("type").(string)
	if typ == "" {
		typ = "string"
		if s.Has("properties") {
			typ = "object"
		}
	}
	nullable, _ := s.Get("nullable").(bool)
	switch typ {
	case "object":
		out := &Shape{Type: ObjectType, Nullable: nullable, Stable: true}
		if p, ok := s.Get("properties").(*Object); ok {
			for _, k := range p.Keys {
				out.addProp(k, oaShape(doc, p.Get(k), k, depth+1))
			}
		}
		return out
	case "array":
		return &Shape{Type: Array, Items: oaShape(doc, s.Get("items"), name, depth+1), Nullable: nullable, Stable: true}
	case "integer":
		return &Shape{Type: Integer, Nullable: nullable, Stable: true}
	case "number":
		return &Shape{Type: Number, Nullable: nullable, Stable: true}
	case "boolean":
		return &Shape{Type: Boolean, Nullable: nullable, Stable: true}
	}
	lo := intOf(s.Get("minLength"))
	hi := intOf(s.Get("maxLength"))
	format, _ := s.Get("format").(string)
	pattern, _ := s.Get("pattern").(string)
	f := oaFormat(format, pattern, name)
	if f == Digits && pattern != "" {
		if m := reFixedDigits.FindStringSubmatch(pattern); m != nil && m[1] != "" {
			a, _ := strconv.Atoi(m[1])
			b := a
			if m[2] != "" {
				b, _ = strconv.Atoi(m[2])
			}
			if lo == 0 {
				lo = a
			}
			if hi == 0 {
				hi = b
			}
		}
	}
	var enum []string
	if e, ok := s.Get("enum").([]any); ok {
		for _, x := range e {
			if str, ok := x.(string); ok {
				enum = append(enum, str)
			}
		}
	}
	if len(enum) > 0 {
		f = None
	}
	return &Shape{Type: String, Format: f, MinLength: lo, MaxLength: hi, Enum: enum, Nullable: nullable, Stable: true}
}

func oaFormat(format, pattern, name string) Format {
	if name != "" && Detect(name, "x") == Secret {
		return Secret
	}
	switch format {
	case "uuid":
		return UUID
	case "email":
		return Email
	case "date":
		return Date
	case "date-time":
		return DateTime
	case "password":
		return Secret
	}
	if pattern != "" && reFixedDigits.MatchString(pattern) {
		return Digits
	}
	return None
}

func intOf(v any) int {
	if n, ok := v.(int64); ok && n >= 0 && n < 1<<20 {
		return int(n)
	}
	return 0
}

func resolve(doc *Object, ref string) any {
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	var cur any = doc
	for _, part := range strings.Split(ref[2:], "/") {
		o, ok := cur.(*Object)
		if !ok {
			return nil
		}
		cur = o.Get(strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~"))
	}
	return cur
}
