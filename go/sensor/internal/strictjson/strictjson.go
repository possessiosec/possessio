// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package strictjson decodes JSON that came from an untrusted host: duplicate
// keys, unknown fields, trailing data and invalid UTF-8 are errors (BK-N63).
// It is the only package of the sensor that imports encoding/json: the others
// encode through Marshal and Encode, which write exactly what encoding/json
// writes, so no file or wire format changes.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// RawMessage is a raw encoded JSON value, decoded later with Decode.
type RawMessage = json.RawMessage

// Marshal encodes v as encoding/json does.
func Marshal(v interface{}) ([]byte, error) { return json.Marshal(v) }

// Encode writes v and a newline to w, as a json.Encoder does.
func Encode(w io.Writer, v interface{}) error { return json.NewEncoder(w).Encode(v) }

// Errors returned by Decode.
var (
	ErrDuplicateKey = errors.New("duplicate_key")
	ErrUnknownField = errors.New("unknown_field")
	ErrTrailingData = errors.New("trailing_data")
	ErrMalformed    = errors.New("malformed")
)

// Decode parses data into v strictly.
func Decode(data []byte, v interface{}) error { return decode(data, v, true) }

// Lenient parses data into v like Decode, but ignores fields v does not
// have: for state files and records that another version of the sensor may
// have written. Duplicate keys, trailing data and invalid UTF-8 are still
// refused, so the value read is never ambiguous.
func Lenient(data []byte, v interface{}) error { return decode(data, v, false) }

func decode(data []byte, v interface{}, exact bool) error {
	if !utf8.Valid(data) {
		return ErrMalformed // encoding/json trocaria por U+FFFD em silêncio
	}
	if err := noDuplicates(data, reflect.TypeOf(v)); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if exact {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(v); err != nil {
		if bytes.Contains([]byte(err.Error()), []byte("unknown field")) {
			return ErrUnknownField
		}
		return ErrMalformed
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrTrailingData
	}
	return nil
}

func noDuplicates(data []byte, t reflect.Type) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walk(dec, 0, t); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrTrailingData
	}
	return nil
}

// MaxDepth bounds nesting, as encoding/json does for Unmarshal: the Token
// walk below would otherwise recurse once per "[" and, with the legacy
// toolchains (Go 1.20, 1.23), overflow the stack on 4 MiB of "[" (BAT-SEN-08).
const MaxDepth = 10000

// walk checks one value for duplicate keys, following the type it will be
// decoded into. An exact repeat is a duplicate everywhere. Keys that differ
// only by case or Unicode folding are a duplicate only in an object decoded
// into a struct, where encoding/json matches field names that way and the last
// one wins; in a map they are different keys (two log paths on Linux). Where
// the type is unknown (interface{}, RawMessage, a custom Unmarshaler, a field
// the struct does not have) only exact repeats count; a RawMessage is checked
// again when it is decoded.
func walk(dec *json.Decoder, depth int, t reflect.Type) error {
	if depth > MaxDepth {
		return ErrMalformed
	}
	t = target(t)
	tok, err := dec.Token()
	if err != nil {
		return ErrMalformed
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		var fields map[string]reflect.Type
		if t != nil && t.Kind() == reflect.Struct {
			fields = structFields(t)
		}
		seen := map[string]bool{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return ErrMalformed
			}
			ks, _ := k.(string)
			key := ks
			var child reflect.Type
			switch {
			case fields != nil:
				// encoding/json casa nomes de campo sem caixa e com dobra Unicode (K Kelvin = k, ſ = s) e o
				// último vence: duas chaves que só diferem assim são o mesmo campo e contam como duplicadas.
				key = fold(ks)
				child = field(fields, ks)
			case t != nil && t.Kind() == reflect.Map:
				child = t.Elem()
			}
			if seen[key] {
				return ErrDuplicateKey
			}
			seen[key] = true
			if err := walk(dec, depth+1, child); err != nil {
				return err
			}
		}
	case '[':
		var child reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			child = t.Elem()
		}
		for dec.More() {
			if err := walk(dec, depth+1, child); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return ErrMalformed
	}
	return nil
}

var unmarshaler = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

// target follows pointers to the type a value is decoded into; nil when the
// shape is not known from the type.
func target(t reflect.Type) reflect.Type {
	for t != nil {
		if t.Implements(unmarshaler) || reflect.PtrTo(t).Implements(unmarshaler) {
			return nil
		}
		if t.Kind() != reflect.Ptr {
			return t
		}
		t = t.Elem()
	}
	return nil
}

// structFields maps the JSON names of a struct's fields to their types, with
// the fields of embedded structs promoted by encoding/json's dominance rule:
// for one name the shallowest field wins; at the same depth a single tagged
// field wins; any other tie drops the name, as encoding/json ignores it.
func structFields(t reflect.Type) map[string]reflect.Type {
	type cand struct {
		typ    reflect.Type
		depth  int
		tagged bool
	}
	byName := map[string][]cand{}
	var collect func(t reflect.Type, depth int, visited map[reflect.Type]bool)
	collect = func(t reflect.Type, depth int, visited map[reflect.Type]bool) {
		if visited[t] || depth > 16 {
			return
		}
		visited[t] = true
		defer delete(visited, t)
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			tag := f.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name := tag
			if j := strings.IndexByte(tag, ','); j >= 0 {
				name = tag[:j]
			}
			ft := f.Type
			if f.Anonymous {
				if ft.Kind() == reflect.Ptr {
					ft = ft.Elem()
				}
				if !f.IsExported() && ft.Kind() != reflect.Struct {
					continue
				}
				if name == "" && ft.Kind() == reflect.Struct {
					collect(ft, depth+1, visited)
					continue
				}
			} else if !f.IsExported() {
				continue
			}
			tagged := name != ""
			if !tagged {
				name = f.Name
			}
			byName[name] = append(byName[name], cand{f.Type, depth, tagged})
		}
	}
	collect(t, 0, map[reflect.Type]bool{})
	out := map[string]reflect.Type{}
	for name, cs := range byName {
		min := cs[0].depth
		for _, c := range cs[1:] {
			if c.depth < min {
				min = c.depth
			}
		}
		var top []cand
		for _, c := range cs {
			if c.depth == min {
				top = append(top, c)
			}
		}
		if len(top) > 1 {
			var tagged []cand
			for _, c := range top {
				if c.tagged {
					tagged = append(tagged, c)
				}
			}
			top = tagged
		}
		if len(top) == 1 {
			out[name] = top[0].typ
		}
	}
	return out
}

// field finds the field a key decodes into: an exact name first, then a
// folded one, as encoding/json does.
func field(fields map[string]reflect.Type, key string) reflect.Type {
	if t, ok := fields[key]; ok {
		return t
	}
	k := fold(key)
	for n, t := range fields {
		if fold(n) == k {
			return t
		}
	}
	return nil
}

// fold leva a chave à forma que o encoding/json usa para casar campos: maiúscula e depois minúscula pega a
// dobra simples do Unicode (ſ → S → s, K Kelvin → k).
func fold(s string) string { return strings.ToLower(strings.ToUpper(s)) }
