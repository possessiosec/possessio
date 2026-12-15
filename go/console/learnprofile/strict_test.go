// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package learnprofile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// NT-141, continued (BK-AP24, BK-AP29): what the console reads from the
// collector and from its own state goes through the strict parser first:
// duplicate members, data after the object and invalid UTF-8 are refused.
func TestNT141StrictInput(t *testing.T) {
	s := NewStore()
	dup := []byte(`{"host":"web01","subjects":[{"name":"shop","exe":"/a","uid":108,"state":"learning","state":"enforce"}]}`)
	s.Apply("web01-tracer", "learn_status", 1, true, dup, t0)
	if s.Get("web01-tracer", "shop") != nil {
		t.Fatal("a line with a duplicate member was applied")
	}
	s.Apply("web01-tracer", "learn_status", 2, false, []byte(`{"host":"web01","subjects":[]} {"x":1}`), t0)
	s.Apply("web01-tracer", "learn_status", 3, false, status("learning"), t0)
	if s.Get("web01-tracer", "shop") == nil {
		t.Fatal("a valid line was refused")
	}
	p := filepath.Join(t.TempDir(), "learn-state.json")
	if err := os.WriteFile(p, []byte(`{"subjects":[],"subjects":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if NewStore().Load(p) == nil {
		t.Fatal("a state file with a duplicate member was loaded")
	}
	var v struct {
		A int `json:"a"`
	}
	for _, bad := range []string{`{"a":1,"a":2}`, `{"a":1}x`, "{\"a\":1,\"b\":\"\xff\"}", `{"a":1,"b":2}`} {
		if Decode([]byte(bad), &v, true) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := Decode([]byte(`{"a":7}`), &v, true); err != nil || v.A != 7 {
		t.Fatalf("%v %d", err, v.A)
	}
	_ = time.Second
}

// TestQuoteEscapes: o caminho com espaço vai entre aspas, e aspas ou barra invertida dentro dele são escapadas, para
// nunca fecharem a citação no perfil (CodeQL go/unsafe-quoting).
func TestQuoteEscapes(t *testing.T) {
	for in, want := range map[string]string{
		"/srv/app/data":       "/srv/app/data",
		"/srv/my app/x":       `"/srv/my app/x"`,
		`/srv/a b" rwx, /** `: `"/srv/a b\" rwx, /** "`,
		`/srv/a b\`:           `"/srv/a b\\"`,
	} {
		if got := quote(in); got != want {
			t.Fatalf("quote(%q) = %q, want %q", in, got, want)
		}
	}
}
