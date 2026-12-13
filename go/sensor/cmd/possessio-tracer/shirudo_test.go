// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const nginxProfile = `{"format":"possessio-shirudo-legacy/1","subject":"nginx-rift","class":"nginx","workers":["/usr/sbin/nginx"],
"exec":[],"web_roots":["/usr/share/nginx/html"],"egress":[],"ingress":{"ports":[8080],"edge":["172.30.0.2"]}}`

// generate writes the policies and the ingress ruleset without loading anything; apply and rollback need root.
func TestShirudoCommands(t *testing.T) {
	dir := t.TempDir()
	prof := filepath.Join(dir, "p.json")
	if err := os.WriteFile(prof, []byte(nginxProfile), 0o600); err != nil {
		t.Fatal(err)
	}
	e := env{euid: func() int { return 1000 }, now: func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }}
	var out, errb bytes.Buffer
	if code := run([]string{"shirudo", "generate", "--profile", prof, "--mode", "observe", "--out", filepath.Join(dir, "out")}, nil, &out, &errb, e); code != 0 {
		t.Fatalf("generate: %d %s", code, errb.String())
	}
	files, _ := filepath.Glob(filepath.Join(dir, "out", "*"))
	if len(files) != 7 || !strings.Contains(out.String(), "possessio-legado-nginx-rift-exec-observe") {
		t.Fatalf("generate wrote %v\n%s", files, out.String())
	}
	for _, args := range [][]string{
		{"shirudo", "apply", "--profile", prof, "--mode", "observe"},
		{"shirudo", "rollback", "--subject", "nginx-rift"},
	} {
		errb.Reset()
		if code := run(args, nil, &out, &errb, e); code == 0 {
			t.Errorf("%v ran without root", args)
		}
	}
	errb.Reset()
	if code := run([]string{"shirudo", "generate", "--profile", prof, "--mode", "enforce", "--out", dir}, nil, &out, &errb, e); code == 0 {
		t.Error("unknown mode accepted")
	}
	if code := run([]string{"shirudo"}, nil, &out, &errb, e); code != 2 {
		t.Error("no subcommand")
	}
}
