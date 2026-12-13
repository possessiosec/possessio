// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUsage(t *testing.T) {
	var out bytes.Buffer
	if code := run(nil, &out); code != 2 {
		t.Fatalf("sem argumentos: %d", code)
	}
	if code := run([]string{"fetch"}, &out); code != 2 {
		t.Fatalf("sem --agents/--out: %d", code)
	}
}

func TestReadAgentsList(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agents.txt")
	if err := os.WriteFile(p, []byte("# aprovados\nhttps://a.example.com\n\n  https://b.example.com  # comentário\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readList(p)
	if err != nil || strings.Join(got, ",") != "https://a.example.com,https://b.example.com" {
		t.Fatalf("%v %v", got, err)
	}
}

// BK-WBA07; ST-809
func TestFailureKeepsTheOldFile(t *testing.T) {
	dir := t.TempDir()
	list, out := filepath.Join(dir, "agents.txt"), filepath.Join(dir, "agents.json")
	_ = os.WriteFile(list, []byte("http://inseguro.example.com\n"), 0o600)
	_ = os.WriteFile(out, []byte("antigo"), 0o600)
	var buf bytes.Buffer
	if code := run([]string{"fetch", "--agents", list, "--out", out}, &buf); code != 1 {
		t.Fatalf("código %d", code)
	}
	if b, _ := os.ReadFile(filepath.Clean(out)); string(b) != "antigo" {
		t.Fatalf("arquivo trocado: %s", b)
	}
}
