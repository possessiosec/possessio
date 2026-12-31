// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"fmt"
	"strings"
	"testing"
)

// engineIOModel learned 60 polling connections whose tokens had only lowercase letters and digits.
func engineIOModel() *Model {
	reqs := []Request{get("/busca?q=mesa"), get("/chat/?sid=abc123")}
	for i := 0; i < 60; i++ {
		reqs = append(reqs, get(fmt.Sprintf("/socket.io/?EIO=4&transport=polling&t=pkb%d&sid=yq3vt0fzr%d", i, i)))
	}
	return learned(reqs...)
}

// PMT-30: t, sid and transport of an Engine.IO request are judged by the form the protocol gives them, not by the
// values the learning window happened to see (BK-PM35, ST-1361).
func TestEngineIOTokens(t *testing.T) {
	m := engineIOModel()
	for _, p := range []string{
		"/socket.io/?EIO=4&transport=polling&t=PkB3x9a_&sid=Yq3vT_0fZr-1aBcDAAAC",
		"/socket.io/?EIO=4&transport=polling&t=PkB3x9a.0",
		"/socket.io/?EIO=4&transport=websocket&sid=Yq3vT_0fZr-1aBcDAAAC",
		"/socket.io/?EIO=4&transport=polling&t=" + strings.Repeat("a", 64),
	} {
		if rs := m.Judge(ex.Extract(get(p))); len(rs) != 0 {
			t.Errorf("%s refused: %v", p, rs)
		}
	}
	for p, want := range map[string]string{
		"/socket.io/?EIO=4&transport=polling&t=a%27+OR+1":                  ReasonClass,
		"/socket.io/?EIO=4&transport=polling&sid=%3Cscript%3E":             ReasonClass,
		"/socket.io/?EIO=4&transport=polling&sid=a.b":                      ReasonClass,
		"/socket.io/?EIO=4&transport=polling&sid=":                         ReasonClass,
		"/socket.io/?EIO=4&transport=polling&sid=%C3%A9":                   ReasonClass,
		"/socket.io/?EIO=4&transport=polling&t=" + strings.Repeat("a", 65): ReasonClass,
		"/socket.io/?EIO=4&transport=../x":                                 ReasonClass,
		"/socket.io/?EIO=4&transport=polling&sid=abc&sid=def":              ReasonRepeated,
		"/socket.io/?EIO=4&transport=polling&debug=1":                      ReasonName,
	} {
		if got := codes(m.Judge(ex.Extract(get(p)))); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

// PMT-30: outside /socket.io/ the same names stay ordinary, and a route that never learned them refuses them.
func TestEngineIOTokensOnlyOnTheirPath(t *testing.T) {
	m := engineIOModel()
	for p, want := range map[string]string{
		"/chat/?sid=Yq3vT_0fZr":                               ReasonClass,
		"/busca?q=mesa&sid=abc123":                            ReasonName,
		"/socket.io/x?EIO=4&transport=polling&sid=Yq3vT_0fZr": ReasonClass,
	} {
		if got := codes(m.Judge(ex.Extract(get(p)))); !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	n := learned(get("/socket.io/?EIO=4&transport=polling"))
	if got := codes(n.Judge(ex.Extract(get("/socket.io/?EIO=4&transport=polling&sid=abc")))); got != ReasonName {
		t.Errorf("a name never learned: %q", got)
	}
}
