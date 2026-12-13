// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionPrintsTier(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"version"}, &out, &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "tier=modern") {
		t.Fatalf("got %q", out.String())
	}
}

func TestScanPrintsSummary(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "index.php"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"scan", d}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var s struct {
		Entries int    `json:"entries"`
		Merkle  string `json:"merkle"`
		Routes  int    `json:"routes"`
	}
	if err := json.Unmarshal(out.Bytes(), &s); err != nil || s.Entries != 1 || len(s.Merkle) != 64 || s.Routes != 1 {
		t.Fatalf("got %q %v", out.String(), err)
	}
}

func TestKeygenRefusesOverwrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k.pem")
	var out bytes.Buffer
	if code := run([]string{"keygen", "--out", p}, &out, &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if code := run([]string{"keygen", "--out", p}, &out, &out); code == 0 {
		t.Fatal("overwrote a key")
	}
}

func TestAuditdRulesPrintedNotInstalled(t *testing.T) {
	d := t.TempDir()
	cfg := filepath.Join(d, "c.json")
	if err := os.WriteFile(cfg, []byte(`{"roots":[{"path":"/srv/www","docroot":true}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run([]string{"auditd-rules", "--roots", "/srv/www,/etc/nginx"}, &out, &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "-w /srv/www -p wa -k possessio_sensor") {
		t.Fatalf("got %q", out.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"rm-rf"}, &out, &out); code != 2 {
		t.Fatalf("exit %d", code)
	}
}
