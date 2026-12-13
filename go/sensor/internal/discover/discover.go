// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package discover reads web server configuration, read-only, and proposes
// document roots and log files (BK-N30). It never edits anything and nothing
// is monitored until the operator confirms it.
package discover

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Proposal of roots and logs.
type Proposal struct {
	Roots []string `json:"roots"`
	Logs  []string `json:"logs"`
}

const maxDepth = 16

type acc struct {
	roots, logs map[string]bool
	seen        map[string]bool
}

func newAcc() *acc {
	return &acc{roots: map[string]bool{}, logs: map[string]bool{}, seen: map[string]bool{}}
}

func (a *acc) proposal() Proposal {
	return Proposal{Roots: keys(a.roots), Logs: keys(a.logs)}
}

func keys(m map[string]bool) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func usableLog(p string) bool {
	if p == "" || p == "off" || strings.HasPrefix(p, "|") || strings.HasPrefix(p, "syslog") ||
		strings.HasPrefix(p, "memory:") || p == "stderr" || strings.HasPrefix(p, "/dev/") {
		return false
	}
	return true
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}

// fields splits on blanks, keeping quoted strings whole.
func fields(s string) []string {
	var out []string
	var cur strings.Builder
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			cur.WriteByte(c)
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
			cur.WriteByte(c)
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func stripComment(line string) string {
	var q byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if q != 0 {
			if c == q {
				q = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			q = c
		} else if c == '#' {
			return line[:i]
		}
	}
	return line
}

func resolve(base, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(base, p)
}

func expand(base, pattern string) []string {
	m, err := filepath.Glob(resolve(base, pattern))
	if err != nil {
		return nil
	}
	sort.Strings(m)
	return m
}

// Nginx reads an nginx configuration and its includes.
func Nginx(path string) (Proposal, error) {
	a := newAcc()
	if err := a.nginx(path, filepath.Dir(path), 0); err != nil {
		return Proposal{}, err
	}
	return a.proposal(), nil
}

func (a *acc) nginx(path, base string, depth int) error {
	if depth > maxDepth || a.seen[path] {
		return nil
	}
	a.seen[path] = true
	b, err := os.ReadFile(filepath.Clean(path)) // configuração do servidor web do próprio host, só leitura
	if err != nil {
		return err
	}
	var clean strings.Builder
	for _, l := range strings.Split(string(b), "\n") {
		clean.WriteString(stripComment(l))
		clean.WriteByte('\n')
	}
	text := strings.NewReplacer("{", ";", "}", ";").Replace(clean.String())
	for _, stmt := range strings.Split(text, ";") {
		f := fields(stmt)
		if len(f) < 2 {
			continue
		}
		arg := unquote(f[1])
		switch f[0] {
		case "root":
			a.roots[resolve(base, arg)] = true
		case "access_log", "error_log":
			if usableLog(arg) {
				a.logs[resolve(base, arg)] = true
			}
		case "include":
			for _, inc := range expand(base, arg) {
				_ = a.nginx(inc, base, depth+1) // include ilegível não derruba a descoberta (melhor esforço)
			}
		}
	}
	return nil
}

// Apache reads an Apache httpd configuration and its includes.
func Apache(path string) (Proposal, error) {
	a := newAcc()
	root := filepath.Dir(filepath.Dir(path))
	if err := a.apache(path, &root, 0); err != nil {
		return Proposal{}, err
	}
	return a.proposal(), nil
}

func (a *acc) apache(path string, serverRoot *string, depth int) error {
	if depth > maxDepth || a.seen[path] {
		return nil
	}
	a.seen[path] = true
	b, err := os.ReadFile(filepath.Clean(path)) // configuração do servidor web do próprio host, só leitura
	if err != nil {
		return err
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || l[0] == '<' {
			continue
		}
		f := fields(l)
		if len(f) < 2 {
			continue
		}
		arg := unquote(f[1])
		switch strings.ToLower(f[0]) {
		case "serverroot":
			*serverRoot = arg
		case "documentroot":
			a.roots[resolve(*serverRoot, arg)] = true
		case "customlog", "transferlog", "errorlog":
			if usableLog(arg) {
				a.logs[resolve(*serverRoot, arg)] = true
			}
		case "include", "includeoptional":
			for _, inc := range expand(*serverRoot, arg) {
				_ = a.apache(inc, serverRoot, depth+1) // include ilegível não derruba a descoberta (melhor esforço)
			}
		}
	}
	return nil
}
