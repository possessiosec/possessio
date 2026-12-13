// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package osinfo

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func repo(p ...string) string { return filepath.Join(append([]string{"..", "..", ".."}, p...)...) }

// The table the agent reads is the installer's table, line for line.
func TestTableMatchesInstaller(t *testing.T) {
	inst, err := os.ReadFile(repo("deploy", "container", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\nOS_TABLE="([^"]*)"`).FindSubmatch(inst)
	if m == nil {
		t.Fatal("OS_TABLE não encontrado no install.sh")
	}
	f, err := os.Open(repo("deploy", "hardening", "os-support.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	tab, err := ParseTable(f)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, e := range tab {
		lines = append(lines, e.ID+" "+e.Version+" "+e.EOL.Format("2006-01-02"))
	}
	if strings.Join(lines, "\n") != strings.TrimSpace(string(m[1])) {
		t.Fatalf("os-support.txt difere do OS_TABLE do install.sh")
	}
}

func TestEOL(t *testing.T) {
	tab := []Entry{{"ubuntu", "24.04", time.Date(2029, 4, 30, 0, 0, 0, 0, time.UTC)}, {"rhel", "9", time.Date(2032, 5, 31, 0, 0, 0, 0, time.UTC)},
		{"sles", "15.7", time.Date(2031, 7, 31, 0, 0, 0, 0, time.UTC)}}
	for _, c := range []struct {
		rel  string
		want string
	}{
		{"ID=ubuntu\nVERSION_ID=\"24.04\"\n", "2029-04-30"},
		{"ID=\"rhel\"\nVERSION_ID=\"9.4\"\n", "2032-05-31"},
		{"ID=sles\nVERSION_ID=\"15.7.1\"\n", "2031-07-31"},
		{"ID=ubuntu\nVERSION_ID=\"20.04\"\n", ""},
	} {
		r, err := ParseRelease(strings.NewReader(c.rel))
		if err != nil {
			t.Fatal(err)
		}
		d, ok := EOL(tab, r)
		if (c.want == "") == ok || (ok && d.Format("2006-01-02") != c.want) {
			t.Errorf("%q: %v %v", c.rel, d, ok)
		}
	}
	if _, err := ParseRelease(strings.NewReader("NAME=x\n")); err == nil {
		t.Fatal("os-release vazio aceito")
	}
	if _, err := ParseTable(strings.NewReader("ubuntu 24.04 amanhã\n")); err == nil {
		t.Fatal("data inválida aceita")
	}
}
