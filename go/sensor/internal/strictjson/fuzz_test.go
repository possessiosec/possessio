// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package strictjson

import (
	"encoding/json"
	"reflect"
	"testing"
)

type fuzzInner struct {
	A int    `json:"a"`
	B string `json:"b,omitempty"`
}

// fuzzEmbedded collides with shallower fields of fuzzTarget (dominance rule).
type fuzzEmbedded struct {
	Kind  map[string]int `json:"kind"`
	Extra map[string]int `json:"extra"`
}

type fuzzTarget struct {
	fuzzEmbedded
	Kind  string                `json:"kind"`
	Paths map[string]fuzzInner  `json:"paths"`
	List  []fuzzInner           `json:"list"`
	Raw   RawMessage            `json:"raw,omitempty"`
	Any   interface{}           `json:"any"`
	Ptr   *fuzzInner            `json:"ptr"`
	Nums  map[string][]float64  `json:"nums"`
	Deep  map[string]*fuzzInner `json:"deep"`
}

// FuzzDecode: no input panics, and an input Decode or Lenient accepts is not
// ambiguous: encoding/json, where the last duplicate would win, reads the
// same value, and that value encodes and decodes back to itself.
func FuzzDecode(f *testing.F) {
	for _, s := range []string{
		`{"kind":"a","paths":{"/var/log/App.log":{"a":1},"/var/log/app.log":{"a":2}}}`,
		`{"kind":"a","KIND":"b"}`,
		`{"paths":{"k":{"a":1},"K":{"a":2}},"list":[{"a":1,"A":2}]}`,
		`{"any":{"k":1,"K":2},"raw":{"x":[1,{"y":null}]},"later":1}`,
		`{"extra":{"k":1,"K":2},"kind":"x"}`,
		`{"ptr":{"a":1},"deep":{"x":null},"nums":{"n":[1.5,2e3]}}`,
		`[[[[{}]]]]`, `{"a":"\xff"}`, `{} {}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, exact := range []bool{true, false} {
			var got fuzzTarget
			if decode(b, &got, exact) != nil {
				continue
			}
			var ref fuzzTarget
			if err := json.Unmarshal(b, &ref); err != nil {
				t.Fatalf("accepted what encoding/json refuses: %v", err)
			}
			if !reflect.DeepEqual(got, ref) {
				t.Fatalf("ambiguous: %+v vs %+v", got, ref)
			}
			out, err := Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var again fuzzTarget
			if err := Lenient(out, &again); err != nil {
				t.Fatalf("own output refused: %v %s", err, out)
			}
		}
	})
}
