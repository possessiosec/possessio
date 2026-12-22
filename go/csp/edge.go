// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"regexp"
	"sort"
	"strings"
)

// How the edge treats a request when possessio-csp does not answer (BK-CP73): open lets the page through, closed
// answers 503 like the WAF. Only an application whose policy refuses something by itself has protection to lose.
const (
	EdgeOff    = "off"
	EdgeOpen   = "open"
	EdgeClosed = "closed"
)

// Blocks reports whether some route of the application refuses something by itself: an enforced policy, scripts
// in enforce, or scripts in monitor while the central's list is not empty (a denied script is refused in monitor
// too, BK-CP92).
func (p *Policy) Blocks(a *App) bool {
	for _, r := range a.Routes {
		switch {
		case r.Enforce != "", r.Scripts.Mode == ScriptEnforce:
			return true
		case r.Scripts.Mode == ScriptMonitor && len(p.DeniedScripts) > 0:
			return true
		}
	}
	return false
}

// EdgeLine is the edge this version asks for, in the form apps.sh csp-edge takes: the mode of the filter (closed
// when some application blocks) and then id=mode for each application, sorted by id. Each application gets its
// own mode at its virtual host, so one that blocks does not take the others down with the service (BK-CP73).
func (p *Policy) EdgeLine() string {
	global := EdgeOpen
	apps := make([]string, 0, len(p.Apps))
	for i := range p.Apps {
		m := EdgeOpen
		if p.Blocks(&p.Apps[i]) {
			m, global = EdgeClosed, EdgeClosed
		}
		apps = append(apps, p.Apps[i].ID+"="+m)
	}
	sort.Strings(apps)
	return strings.Join(append([]string{global}, apps...), " ")
}

var (
	edgeVhostRE  = regexp.MustCompile(`^ *# possessio-csp:begin vhost ([a-z0-9][a-z0-9._-]*) (open|closed)$`)
	edgeNameRE   = regexp.MustCompile(`^ *- name: ([A-Za-z0-9._-]+)$`)
	edgeDomainRE = regexp.MustCompile(`^ *domains: `)
)

// EdgeState is what an Envoy configuration written by apps.sh does when possessio-csp does not answer: the mode of
// the filter (off without it) and the effective mode of each virtual host (its own, or the filter's).
type EdgeState struct {
	Mode  string
	Hosts map[string]string
}

// ReadEdge reads the possessio-csp blocks apps.sh writes in the edge configuration.
func ReadEdge(config string) EdgeState {
	st := EdgeState{Mode: EdgeOff, Hosts: map[string]string{}}
	own := map[string]string{}
	var vhosts []string
	inFilter, last := false, ""
	for _, line := range strings.Split(config, "\n") {
		switch {
		case strings.Contains(line, "# possessio-csp:begin filter"):
			inFilter, st.Mode = true, EdgeClosed
		case strings.Contains(line, "# possessio-csp:end filter"):
			inFilter = false
		case inFilter && strings.TrimSpace(line) == "failure_mode_allow: true":
			st.Mode = EdgeOpen
		}
		if m := edgeVhostRE.FindStringSubmatch(line); m != nil {
			own[m[1]] = m[2]
		}
		if m := edgeNameRE.FindStringSubmatch(line); m != nil {
			last = m[1]
		} else if edgeDomainRE.MatchString(line) && last != "" {
			vhosts = append(vhosts, last)
		}
	}
	if st.Mode == EdgeOff {
		return st
	}
	for _, v := range vhosts {
		st.Hosts[v] = st.Mode
		if m, ok := own[v]; ok {
			st.Hosts[v] = m
		}
	}
	return st
}

// EdgeDiff lists, for the console and start.sh, where the edge does not do what the version in force asks when the
// service is missing: "*" for the filter, or the application id. Applications without a virtual host are left out.
func (p *Policy) EdgeDiff(st EdgeState) []string {
	f := strings.Fields(p.EdgeLine())
	var out []string
	if st.Mode != f[0] {
		out = append(out, "*")
	}
	for _, kv := range f[1:] {
		id, want, _ := strings.Cut(kv, "=")
		if got, ok := st.Hosts[id]; ok && got != want {
			out = append(out, id)
		}
	}
	return out
}
