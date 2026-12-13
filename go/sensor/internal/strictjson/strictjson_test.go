// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package strictjson

import (
	"bytes"
	"errors"
	"testing"
)

type small struct {
	A int    `json:"a"`
	B string `json:"b,omitempty"`
}

// Lenient refuses what makes JSON ambiguous (duplicate keys, also folded
// ones; trailing data; malformed input) but ignores unknown fields, for files
// an older or newer version of the sensor may have written.
func TestLenient(t *testing.T) {
	var v small
	if err := Lenient([]byte(`{"a":1,"later":true}`), &v); err != nil || v.A != 1 {
		t.Fatalf("unknown field: %v %+v", err, v)
	}
	for in, want := range map[string]error{
		`{"a":1,"a":2}`:    ErrDuplicateKey,
		`{"a":1,"A":2}`:    ErrDuplicateKey,
		`{"a":1} {"a":2}`:  ErrTrailingData,
		`{"a":1`:           ErrMalformed,
		`{"a":"x"}`:        ErrMalformed,
		"{\"b\":\"\xff\"}": ErrMalformed,
	} {
		if err := Lenient([]byte(in), &small{}); !errors.Is(err, want) {
			t.Errorf("%q: got %v, want %v", in, err, want)
		}
	}
}

// Invalid UTF-8 is refused by Decode too: encoding/json would replace it
// silently, so two different inputs would decode to the same value.
func TestDecodeRefusesInvalidUTF8(t *testing.T) {
	if err := Decode([]byte("{\"b\":\"\xff\"}"), &small{}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v", err)
	}
}

// Marshal and Encode write what encoding/json writes, so files and wire
// formats do not change.
func TestMarshalAndEncode(t *testing.T) {
	b, err := Marshal(small{A: 1})
	if err != nil || string(b) != `{"a":1}` {
		t.Fatalf("%s %v", b, err)
	}
	var buf bytes.Buffer
	if err := Encode(&buf, map[string]uint64{"ack": 7}); err != nil || buf.String() != "{\"ack\":7}\n" {
		t.Fatalf("%q %v", buf.String(), err)
	}
	var r struct {
		P RawMessage `json:"p"`
	}
	if err := Decode([]byte(`{"p":{"x":1}}`), &r); err != nil || string(r.P) != `{"x":1}` {
		t.Fatalf("raw %s %v", r.P, err)
	}
}

// Map keys are data: two keys that differ only in case or by Unicode folding
// are two entries (two log paths on Linux), and only an exact repeat is a
// duplicate. Folding counts only where the target is a struct, because only
// there encoding/json matches field names without case.
func TestFoldOnlyForStructFields(t *testing.T) {
	var m map[string]small
	in := `{"/var/log/App.log":{"a":1},"/var/log/app.log":{"a":2},"k":{"a":3},"K":{"a":4}}`
	if err := Lenient([]byte(in), &m); err != nil || len(m) != 4 || m["/var/log/App.log"].A != 1 {
		t.Fatalf("map keys: %v %v", err, m)
	}
	if err := Decode([]byte(`{"x":{"a":1},"x":{"a":2}}`), &m); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("exact repeat in a map: %v", err)
	}
	// Inside each map value the target is a struct again: folding counts.
	if err := Decode([]byte(`{"x":{"a":1,"A":2}}`), &m); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("fold in a struct under a map: %v", err)
	}
	var s struct {
		Kind string            `json:"kind"`
		Tags map[string]string `json:"tags"`
		List []small           `json:"list"`
		Any  interface{}       `json:"any"`
	}
	for in, want := range map[string]error{
		`{"kind":"a","Kind":"b"}`:               ErrDuplicateKey, // K Kelvin folds to k
		`{"tags":{"k":"1","K":"2"},"kind":"x"}`: nil,
		`{"list":[{"a":1},{"a":1,"A":2}]}`:      ErrDuplicateKey,
		`{"any":{"k":1,"K":2}}`:                 nil,
		`{"any":{"k":1,"k":2}}`:                 ErrDuplicateKey,
		`{"tags":{"k":"1","k":"2"}}`:            ErrDuplicateKey,
		`{"later":{"k":1,"K":2},"kind":"x"}`:    nil,
	} {
		if err := Lenient([]byte(in), &s); !errors.Is(err, want) && !(want == nil && err == nil) {
			t.Errorf("%s: got %v, want %v", in, err, want)
		}
	}
}

type domInner struct {
	X map[string]int `json:"x"`
}

type domTie1 struct {
	Y map[string]int
}

type domTie2 struct {
	Y map[string]int
}

// Embedded fields follow encoding/json's dominance rule: the shallower field
// wins over an embedded one with the same JSON name, a tagged field wins a tie
// at the same depth, and an untagged tie drops both names.
func TestEmbeddedFieldDominance(t *testing.T) {
	var shallow struct {
		domInner
		X struct {
			A int `json:"a"`
		} `json:"x"`
	}
	if err := Decode([]byte(`{"x":{"a":1,"A":2}}`), &shallow); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("shallow struct field: got %v", err)
	}
	var tie struct {
		domTie1
		domTie2
	}
	// Y is dropped by encoding/json: it is unknown, only exact repeats count.
	if err := Lenient([]byte(`{"Y":{"k":1,"K":2}}`), &tie); err != nil {
		t.Fatalf("untagged tie: got %v", err)
	}
	var deep struct {
		domInner
	}
	if err := Decode([]byte(`{"x":{"k":1,"K":2}}`), &deep); err != nil {
		t.Fatalf("promoted map field: got %v", err)
	}
}
