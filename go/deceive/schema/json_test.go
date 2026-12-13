// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package schema

import "testing"

func TestStrictJSON(t *testing.T) {
	v, err := ParseJSON([]byte(`{"a":[1,2.5,true,null,"x\"yé"],"b":{"c":-3}}`))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := WriteJSON(v)
	if out != `{"a":[1,2.5,true,null,"x\"yé"],"b":{"c":-3}}` {
		t.Fatal(out)
	}
	for _, bad := range []string{`{"a":1`, `[1] x`, `{"a":1,"a":2}`, "\"\xff\"", `"\ud800"`, `01`, `1.`, `{"a" 1}`, `[1,]`, "\"a\x01\""} {
		if _, err := ParseJSON([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	deep := ""
	for i := 0; i < 100; i++ {
		deep += "["
	}
	for i := 0; i < 100; i++ {
		deep += "]"
	}
	if _, err := ParseJSON([]byte(deep)); err == nil {
		t.Error("accepted deep nesting")
	}
	if s, _ := WriteJSON("a\nb\x01"); s != `"a\nb\u0001"` {
		t.Error(s)
	}
}
