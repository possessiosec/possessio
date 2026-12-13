// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package statefile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestStateFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	if err := WriteJSON(p, map[string]int{"seq": 7}); err != nil {
		t.Fatal(err)
	}
	var v map[string]int
	if err := ReadJSON(p, &v); err != nil || v["seq"] != 7 {
		t.Fatalf("%v %v", v, err)
	}
	if fi, _ := os.Stat(p); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if Exists(p + ".tmp") {
		t.Fatal("temporary left behind")
	}
	if _, err := ReadCapped(p, 3); err == nil {
		t.Fatal("larger than the cap")
	}
	log := filepath.Join(dir, "audit.log")
	if Append(log, []byte("a")) != nil || Append(log, []byte("b")) != nil {
		t.Fatal("append")
	}
	if b, _ := ReadCapped(log, 100); string(b) != "a\nb\n" {
		t.Fatalf("%q", b)
	}
	if Remove(log) != nil || Exists(log) || Remove(log) != nil {
		t.Fatal("remove, twice")
	}
}

// A state file is read without ambiguity: duplicate keys and trailing data
// are refused; fields from another version of the sensor are ignored.
func TestReadJSONRefusesAmbiguousState(t *testing.T) {
	dir := t.TempDir()
	for name, in := range map[string]string{"dup": `{"seq":1,"seq":9}`, "trail": `{"seq":1}{"seq":9}`} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(in), 0o600); err != nil {
			t.Fatal(err)
		}
		var v map[string]int
		if ReadJSON(p, &v) == nil {
			t.Errorf("%s accepted: %v", name, v)
		}
	}
	p := filepath.Join(dir, "newer")
	if err := os.WriteFile(p, []byte(`{"seq":1,"later":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var v struct {
		Seq int `json:"seq"`
	}
	if err := ReadJSON(p, &v); err != nil || v.Seq != 1 {
		t.Fatalf("%v %+v", err, v)
	}
}
