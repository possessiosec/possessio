// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package shirudo

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessio/sensor/internal/strictjson"
)

// Runner runs a host tool without a shell (fence.ExecRunner on a server).
type Runner interface {
	Run(argv []string) ([]byte, error)
}

// Files is the part of the file system the tracer writes: replaced in tests.
type Files interface {
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte) error
	Remove(name string) error
}

// Tools are the host's own programs, by absolute path (BK-SL41).
type Tools struct {
	Tetra     []string // tetra and its fixed arguments (server address)
	NFT       string
	IPTables  string
	IP6Tables string
}

// Host is what Apply and Rollback touch.
type Host struct {
	Run       Runner
	Files     Files
	Tools     Tools
	PolicyDir string // where Tetragon reads policies at start (tetragon.tp.d)
	StateDir  string
	Now       func() time.Time
}

// State is the tracer's record of one subject (BK-SL25).
type State struct {
	Subject      string   `json:"subject"`
	Mode         string   `json:"mode"` // "", observe, block
	Previous     string   `json:"previous"`
	SHA256       string   `json:"sha256"`
	Level        string   `json:"level"`
	Policies     []string `json:"policies"`
	Ingress      string   `json:"ingress"` // nft, iptables or ""
	Ports        []uint16 `json:"ports,omitempty"`
	ObserveSince string   `json:"observe_since,omitempty"`
	Applied      string   `json:"applied,omitempty"`
	Early        bool     `json:"early,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

const fileHeader = "# Gerado por possessio-tracer shirudo"

func (h Host) statePath(subject string) string {
	return filepath.Join(h.StateDir, "shirudo-"+subject+".json")
}

func (h Host) profileCopy(subject string) string {
	return filepath.Join(h.StateDir, "shirudo-"+subject+".profile.json")
}

// LoadState reads the subject's state; a missing file is the empty state.
func (h Host) LoadState(subject string) (State, error) {
	b, err := h.Files.ReadFile(h.statePath(subject))
	if errors.Is(err, os.ErrNotExist) {
		return State{Subject: subject}, nil
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := strictjson.Lenient(b, &s); err != nil || s.Subject != subject {
		return State{}, fmt.Errorf("state of %s unreadable", subject)
	}
	return s, nil
}

func (h Host) saveState(s State) error {
	b, err := strictjson.Marshal(s)
	if err != nil {
		return err
	}
	return h.Files.WriteFile(h.statePath(s.Subject), append(b, '\n'))
}

// ApplyOptions are the operator's choices for one application.
type ApplyOptions struct {
	Mode             string
	Early            bool
	Reason           string
	AcceptUnseenEdge bool
	LastWouldBlock   time.Time // from the export since observation started
}

// Apply loads the subject's policies in the mode asked and the ingress lock
// (BK-SL10, BK-SL20..BK-SL25, BK-SL30..BK-SL35). Observation never needs a
// decision; block needs readiness or --early with a reason, and an edge seen
// connecting. New policies go in before the old ones leave, so the subject
// is never left without its current containment; a failure removes what this
// run added and keeps the previous state.
func (h Host) Apply(p *Profile, probe Probe, o ApplyOptions) (*Set, State, error) {
	st, err := h.LoadState(p.Subject)
	if err != nil {
		return nil, st, err
	}
	now := h.Now().UTC()
	since, _ := time.Parse(time.RFC3339, st.ObserveSince)
	lastNew, _ := time.Parse(time.RFC3339, p.LastNew)
	r := Readiness{ObserveSince: since, LastWouldBlock: o.LastWouldBlock, LastNew: lastNew, Routines: p.Routines, Now: now}
	if o.Mode == ModeBlock {
		if err := CanBlock(r, o.Early, o.Reason); err != nil {
			return nil, st, err
		}
		in := p.Ingress
		if in != nil {
			// A pooled edge connection opened before observation never shows an
			// accept: the established connections of this network namespace count
			// as seen for the lockout check (BK-SL33).
			c := *in
			tcp4, _ := h.Files.ReadFile("/proc/net/tcp")
			tcp6, _ := h.Files.ReadFile("/proc/net/tcp6")
			c.Seen = append(append([]string(nil), in.Seen...), LiveSources(tcp4, tcp6, in.Ports)...)
			in = &c
		}
		if err := CheckLockout(in, o.AcceptUnseenEdge); err != nil {
			return nil, st, err
		}
	}
	set, err := Generate(p, o.Mode, probe.Enforcement())
	if err != nil {
		return nil, st, err
	}
	next := st
	next.Previous, next.Mode, next.SHA256, next.Level = st.Mode, o.Mode, set.SHA256, probe.Level
	next.Early, next.Reason = false, ""
	if o.Mode == ModeBlock {
		next.Early = len(r.Missing()) > 0 // recorded and reported: block before readiness (BK-SL23)
		next.Reason = o.Reason
	}
	next.Applied = now.Format(time.RFC3339)
	if o.Mode == ModeObserve && st.ObserveSince == "" {
		next.ObserveSince = next.Applied
	}

	if probe.Level == LevelEBPF {
		added, err := h.loadPolicies(set, st.Policies)
		if err != nil {
			h.unloadPolicies(added)
			return nil, st, err
		}
		keep := map[string]bool{}
		for _, n := range set.Names() {
			keep[n] = true
		}
		var old []string
		for _, n := range st.Policies {
			if !keep[n] {
				old = append(old, n)
			}
		}
		h.unloadPolicies(old)
		next.Policies = set.Names()
	} else {
		next.Policies = nil
	}

	if p.Ingress != nil {
		kind, err := h.applyIngress(p, o.Mode, st)
		if err != nil {
			return nil, st, err
		}
		next.Ingress, next.Ports = kind, p.Ingress.Ports
	}
	raw, err := p.Marshal()
	if err != nil {
		return nil, st, err
	}
	if err := h.Files.WriteFile(h.profileCopy(p.Subject), raw); err != nil {
		return nil, st, err
	}
	return set, next, h.saveState(next)
}

func (h Host) policyFile(name string) string { return filepath.Join(h.PolicyDir, name+".yaml") }

func ours(b []byte) bool { return strings.HasPrefix(string(b), fileHeader) }

func (h Host) loadPolicies(set *Set, current []string) ([]string, error) {
	cur := map[string]bool{}
	for _, n := range current {
		cur[n] = true
	}
	var added []string
	for _, pol := range set.Policies {
		f := h.policyFile(pol.Name)
		if b, err := h.Files.ReadFile(f); err == nil && !ours(b) {
			return added, fmt.Errorf("%s exists and was not written by the tracer; refusing to replace it", f)
		}
		if cur[pol.Name] { // same name, new content: replace in the agent
			if out, err := h.Run.Run(append(append([]string(nil), h.Tools.Tetra...), "tracingpolicy", "delete", pol.Name)); err != nil {
				return added, fmt.Errorf("tetra delete %s: %v: %s", pol.Name, err, strings.TrimSpace(string(out)))
			}
		}
		if err := h.Files.WriteFile(f, pol.YAML); err != nil {
			return added, err
		}
		if out, err := h.Run.Run(append(append([]string(nil), h.Tools.Tetra...), "tracingpolicy", "add", f)); err != nil {
			_ = h.Files.Remove(f)
			return added, fmt.Errorf("tetra add %s: %v: %s", pol.Name, err, strings.TrimSpace(string(out)))
		}
		added = append(added, pol.Name)
	}
	return added, nil
}

func (h Host) unloadPolicies(names []string) {
	for _, n := range names {
		_, _ = h.Run.Run(append(append([]string(nil), h.Tools.Tetra...), "tracingpolicy", "delete", n)) // já ausente no agente é o estado desejado
		f := h.policyFile(n)
		if b, err := h.Files.ReadFile(f); err == nil && ours(b) {
			_ = h.Files.Remove(f)
		}
	}
}

func (h Host) applyIngress(p *Profile, mode string, st State) (string, error) {
	if h.Tools.NFT != "" {
		rs, err := NFTRuleset(p.Subject, p.Ingress, mode)
		if err != nil {
			return "", err
		}
		f := filepath.Join(h.StateDir, "shirudo-"+p.Subject+".nft")
		if err := h.Files.WriteFile(f, []byte(rs)); err != nil {
			return "", err
		}
		if out, err := h.Run.Run([]string{h.Tools.NFT, "-f", f}); err != nil {
			return "", fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return "nft", nil
	}
	if h.Tools.IPTables == "" {
		return "", errors.New("ingress: neither nft nor iptables configured")
	}
	for _, c := range IPTablesRemove(h.Tools.IPTables, h.Tools.IP6Tables, p.Subject, uniqPorts(st.Ports, p.Ingress.Ports)) {
		_, _ = h.Run.Run(c) // cadeia ausente é o estado desejado
	}
	cmds, err := IPTablesCmds(h.Tools.IPTables, h.Tools.IP6Tables, p.Subject, p.Ingress, mode)
	if err != nil {
		return "", err
	}
	for _, c := range cmds {
		if out, err := h.Run.Run(c); err != nil {
			for _, r := range IPTablesRemove(h.Tools.IPTables, h.Tools.IP6Tables, p.Subject, p.Ingress.Ports) {
				_, _ = h.Run.Run(r)
			}
			return "", fmt.Errorf("iptables: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	return "iptables", nil
}

func uniqPorts(a, b []uint16) []uint16 {
	seen := map[uint16]bool{}
	var out []uint16
	for _, l := range [][]uint16{a, b} {
		for _, p := range l {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// Rollback is the one command that undoes block (BK-SL26): from block it
// goes back to observation with the profile last applied; with all, or from
// observation, it removes every policy and the ingress lock of the subject.
func (h Host) Rollback(subject string, probe Probe, all bool) (State, error) {
	st, err := h.LoadState(subject)
	if err != nil {
		return st, err
	}
	if st.Mode == ModeBlock && !all {
		raw, err := h.Files.ReadFile(h.profileCopy(subject))
		if err != nil {
			return st, fmt.Errorf("rollback: profile copy: %v (use --all to remove everything)", err)
		}
		p, err := Load(raw)
		if err != nil {
			return st, err
		}
		_, next, err := h.Apply(p, probe, ApplyOptions{Mode: ModeObserve})
		return next, err
	}
	h.unloadPolicies(st.Policies)
	switch st.Ingress {
	case "nft":
		for _, c := range NFTRemove(h.Tools.NFT, subject) {
			_, _ = h.Run.Run(c)
		}
	case "iptables":
		for _, c := range IPTablesRemove(h.Tools.IPTables, h.Tools.IP6Tables, subject, st.Ports) {
			_, _ = h.Run.Run(c)
		}
	}
	next := State{Subject: subject, Previous: st.Mode, Applied: h.Now().UTC().Format(time.RFC3339)}
	return next, h.saveState(next)
}
