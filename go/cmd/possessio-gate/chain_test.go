// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/gate"
)

// run is one gate process writing n decisions to the decision log file, chained from resumeChain.
func run(t *testing.T, path, genesis string, n int) {
	t.Helper()
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	l := gate.NewJSONDecisionLog(f, 16, resumeChain(path, genesis))
	for i := 0; i < n; i++ {
		l.Record(gate.DecisionRecord{At: time.Unix(1797000000, 0), RID: "r", Route: "dvwa", Mode: "monitor", Decision: "allow", Status: 200, ConfigHash: genesis})
	}
	l.Close()
	_ = f.Close()
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// Every gate start chained again from the configuration hash, so each restart showed as a break
// (audit.chain_broken, critical) in the console and the SIEM: three after the reboot of an amd64 install.
// The gate continues the chain of the file it appends to.
func TestDecisionLogChainSurvivesRestarts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "decisions.log")
	run(t, p, "cfg-a", 2)
	run(t, p, "cfg-a", 1)
	run(t, p, "cfg-b", 2) // a new configuration also restarts the gate
	ls := lines(t, p)
	if len(ls) != 5 {
		t.Fatalf("%d lines", len(ls))
	}
	if n := audit.VerifyChain("cfg-a", ls); n != 0 {
		t.Fatalf("chain broken at line %d across restarts", n)
	}
}

func TestResumeChainStartsFromGenesis(t *testing.T) {
	d := t.TempDir()
	if g := resumeChain(filepath.Join(d, "none.log"), "cfg"); g != "cfg" {
		t.Errorf("missing file: %q", g)
	}
	empty := filepath.Join(d, "empty.log")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if g := resumeChain(empty, "cfg"); g != "cfg" {
		t.Errorf("empty file (new or just rotated): %q", g)
	}
}

// A damaged last line is never adopted: the gate starts from the configuration hash and the damage stays visible
// as a break.
func TestResumeChainRefusesDamagedTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "decisions.log")
	run(t, p, "cfg", 2)
	ls := lines(t, p)
	var m map[string]any
	if err := json.Unmarshal([]byte(ls[1]), &m); err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(ls[1], `"status":200`, `"status":403`, 1)
	if edited == ls[1] {
		t.Fatalf("test line has no status: %s", ls[1])
	}
	if err := os.WriteFile(p, []byte(ls[0]+"\n"+edited+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if g := resumeChain(p, "cfg"); g != "cfg" {
		t.Errorf("edited last line adopted: %q", g)
	}
	// A partial last line (crash in the middle of a write) is skipped: the last complete line counts.
	if err := os.WriteFile(p, []byte(ls[0]+"\n"+ls[1]+"\n"+`{"v":1,"seq":3,"ts"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if g := resumeChain(p, "cfg"); g != m["hash"] {
		t.Errorf("partial tail: got %q, want the last complete line's hash %v", g, m["hash"])
	}
}

// main continues the chain of the file it appends to; with stdout only (no file) there is nothing to continue.
func TestMainResumesDecisionLogChain(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "gate.NewJSONDecisionLog(logOut, 65536, genesis)") || !strings.Contains(string(b), "genesis = resumeChain(path, cfg.Hash)") {
		t.Error("main.go does not resume the decision log chain from POSSESSIO_DECISION_LOG_FILE")
	}
}

// Restart right after a rotation: the current file is empty, the chain goes on from the newest rotated file.
func TestResumeChainAfterRotation(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "decisions.log")
	run(t, p, "cfg", 1)
	old := lines(t, p)
	if err := os.Rename(p, p+".20261213T120000.000000000Z"); err != nil {
		t.Fatal(err)
	}
	run(t, p, "cfg", 1)
	if err := os.Rename(p, p+".20261213T180000.000000000Z"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, p, "cfg", 1)
	all := append(append(old, lines(t, p+".20261213T180000.000000000Z")...), lines(t, p)...)
	if n := audit.VerifyChain("cfg", all); n != 0 {
		t.Fatalf("chain broken at line %d across rotation and restart", n)
	}
}
