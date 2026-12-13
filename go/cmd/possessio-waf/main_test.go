// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/waf"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadPatchDirTakesOnlyPackagesAndRefusesBigFiles(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "vp-1.vpatch.json", "{}")
	write(t, dir, "notes.txt", "x")
	write(t, dir, "big.vpatch.json", strings.Repeat(" ", 300<<10))
	if err := os.Mkdir(filepath.Join(dir, "sub.vpatch.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := readPatchDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || string(files["vp-1.vpatch.json"]) != "{}" {
		t.Fatalf("%v", len(files))
	}
	// Arquivo grande não é lido inteiro: entra truncado logo acima do limite e o Verify recusa com TOO_LARGE.
	if b := files["big.vpatch.json"]; len(b) != (256<<10)+1 {
		t.Fatalf("lido %d bytes", len(b))
	}
	if files, err := readPatchDir(""); err != nil || files != nil {
		t.Fatalf("sem diretório: %v %v", files, err)
	}
}

func TestReadPatchModes(t *testing.T) {
	dir := t.TempDir()
	m, err := readPatchModes(write(t, dir, "m.json", `{"vp-1":"enforce","vp-2":"monitor"}`))
	if err != nil || m["vp-1"] != waf.ModeEnforce || m["vp-2"] != waf.ModeMonitor {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{`{"vp-1":"off"}`, `{"vp-1":1}`, `[]`, `{"vp-1":"enforce","vp-1":"monitor"}`} {
		if _, err := readPatchModes(write(t, dir, "bad.json", bad)); err == nil {
			t.Errorf("aceitou %s", bad)
		}
	}
	if m, err := readPatchModes(""); err != nil || len(m) != 0 {
		t.Fatalf("sem arquivo de modos: %v %v", m, err)
	}
}
