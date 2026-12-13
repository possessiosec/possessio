// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package shirudo

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Reasons, one TracingPolicy each (BK-SL11..BK-SL16).
const (
	ReasonExec     = "exec"     // a program outside the profile
	ReasonWebWrite = "webwrite" // a write under a web root
	ReasonSocket   = "socket"   // an SCTP or AF_ALG socket
	ReasonModule   = "module"   // a kernel module load or autoload request
	ReasonEgress   = "egress"   // an outbound IPv4 connection outside the profile
	ReasonIngress  = "ingress"  // who connects to the worker (always observation; the lock is netfilter)
)

// Socket constants used by the socket policy (include/linux/socket.h, in.h).
const (
	afALG      = 38
	ipprotoSCT = 132
)

// Enforcement is how block mode refuses, per hook, decided by the probe
// (BK-SL12). Override returns EPERM from the hook when the kernel allows
// error injection there: the call fails and the process lives. Where it does
// not, only the exec hook kills, because the process dying there is the child
// about to become the forbidden program; every other hook keeps recording
// without refusing, since killing a single-process runtime (node, ruby) would
// take the application down with the attack.
type Enforcement struct {
	Override map[string]bool // kernel function -> bpf_override_return allowed
}

const (
	actOverride = "override"
	actKill     = "sigkill"
	actPost     = "post"
)

func (e Enforcement) action(fn string, killSafe bool) string {
	switch {
	case e.Override[fn]:
		return actOverride
	case killSafe:
		return actKill
	}
	return actPost
}

// Refuses says whether block mode refuses for a reason on this host, or only
// records (BK-SL12): the operator and the status read it.
func (e Enforcement) Refuses(reason string) bool {
	switch reason {
	case ReasonExec:
		return true
	case ReasonWebWrite:
		return e.Override["sys_openat"]
	case ReasonSocket:
		return e.Override["sys_socket"]
	case ReasonModule:
		return e.Override["sys_finit_module"] && e.Override["sys_init_module"]
	case ReasonEgress:
		return e.Override["sys_connect"]
	}
	return false
}

// Policy is one generated TracingPolicy.
type Policy struct {
	Name   string
	Reason string
	YAML   []byte
}

// Set is the policies of one subject in one mode, with a hash over all of
// them (BK-SL17): the same profile and mode give the same bytes.
type Set struct {
	Subject  string
	Mode     string
	Policies []Policy
	SHA256   string
}

// PolicyPrefix is the name every policy of a subject starts with; the
// tracer never touches a policy without it (BK-SL41).
func PolicyPrefix(subject string) string { return "possessio-legado-" + subject + "-" }

// Generate builds the policy set for a profile (BK-SL10..BK-SL17).
func Generate(p *Profile, mode string, enf Enforcement) (*Set, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if mode != ModeObserve && mode != ModeBlock {
		return nil, errors.New("mode must be observe or block")
	}
	p.normalize()
	g := gen{p: p, mode: mode, enf: enf}
	s := &Set{Subject: p.Subject, Mode: mode}
	add := func(reason string, body string) {
		name := PolicyPrefix(p.Subject) + reason + "-" + mode
		s.Policies = append(s.Policies, Policy{Name: name, Reason: reason, YAML: []byte(g.header(name, reason) + body)})
	}
	add(ReasonExec, g.exec())
	if len(p.WebRoots) > 0 {
		add(ReasonWebWrite, g.webwrite())
	}
	add(ReasonSocket, g.socket())
	add(ReasonModule, g.module())
	add(ReasonEgress, g.egress())
	if p.Ingress != nil {
		add(ReasonIngress, g.ingress())
	}
	h := sha256.New()
	for _, pol := range s.Policies {
		h.Write([]byte(pol.Name))
		h.Write([]byte{0})
		h.Write(pol.YAML)
		h.Write([]byte{0})
	}
	s.SHA256 = hex.EncodeToString(h.Sum(nil))
	return s, nil
}

type gen struct {
	p    *Profile
	mode string
	enf  Enforcement
}

func q(s string) string { return strconv.Quote(s) } // a YAML double-quoted scalar accepts Go's escapes for this charset

func (g gen) header(name, reason string) string {
	return "# Gerado por possessio-tracer shirudo a partir do perfil aprendido; não edite à mão.\n" +
		"apiVersion: cilium.io/v1alpha1\n" +
		"kind: TracingPolicy\n" +
		"metadata:\n" +
		"  name: " + q(name) + "\n" +
		"  labels:\n" +
		"    possessio.scope: \"legacy\"\n" +
		"    possessio.subject: " + q(g.p.Subject) + "\n" +
		"    possessio.reason: " + q(reason) + "\n" +
		"    possessio.mode: " + q(g.mode) + "\n" +
		"spec:\n" +
		"  kprobes:\n"
}

func list(indent string, xs []string) string {
	var b strings.Builder
	for _, x := range xs {
		b.WriteString(indent + "- " + q(x) + "\n")
	}
	return b.String()
}

// workers: the web worker and every process that descends from it.
func (g gen) workers(indent string) string {
	return indent + "- matchBinaries:\n" +
		indent + "    - operator: \"In\"\n" +
		indent + "      followChildren: true\n" +
		indent + "      values:\n" + list(indent+"        ", g.p.Workers)
}

// actions: Post always; in block, what Enforcement.action allows for the hook.
// observeOnly hooks never refuse (witnesses and the ingress record).
func (g gen) actions(indent, fn string, observeOnly, killSafe bool) string {
	out := indent + "  matchActions:\n" + indent + "    - action: Post\n"
	if g.mode != ModeBlock || observeOnly {
		return out
	}
	switch g.enf.action(fn, killSafe) {
	case actOverride:
		return out + indent + "    - action: Override\n" + indent + "      argError: -1\n"
	case actKill:
		return out + indent + "    - action: Sigkill\n"
	}
	return out
}

func kprobe(call string, syscall bool, args ...string) string {
	s := "    - call: " + q(call) + "\n      syscall: " + strconv.FormatBool(syscall) + "\n"
	if len(args) > 0 {
		s += "      args:\n"
		for i, t := range args {
			s += "        - index: " + strconv.Itoa(i) + "\n          type: " + q(t) + "\n"
		}
	}
	return s + "      selectors:\n"
}

// BK-SL11: the worker and its descendants execute only the worker itself
// and the programs of the profile. The hook cannot fail, so block kills the
// process at exec: the forked child, never the worker that forked it.
func (g gen) exec() string {
	allowed := uniq(append(append([]string(nil), g.p.Workers...), g.p.Exec...))
	return kprobe("security_bprm_creds_for_exec", false, "linux_binprm") +
		g.workers("        ") +
		"          matchArgs:\n" +
		"            - index: 0\n" +
		"              operator: \"NotEqual\"\n" +
		"              values:\n" + list("                ", allowed) +
		g.actions("        ", "security_bprm_creds_for_exec", false, true)
}

func (g gen) roots() []string {
	var roots []string
	for _, r := range g.p.WebRoots {
		roots = append(roots, strings.TrimSuffix(r, "/")+"/")
	}
	return roots
}

// BK-SL13: no write under a web root (a dropped web shell, a changed page).
// The LSM hook sees the resolved path of every write and records it; in
// block, opening for write or creation under the root, and renaming into it,
// fail with EPERM at the syscall. A relative path opened from inside the
// root escapes the syscall match and is still recorded by the LSM hook.
func (g gen) webwrite() string {
	roots := g.roots()
	out := kprobe("security_file_permission", false, "file", "int") +
		g.workers("        ") +
		"          matchArgs:\n" +
		"            - index: 0\n" +
		"              operator: \"Prefix\"\n" +
		"              values:\n" + list("                ", roots) +
		"            - index: 1\n" +
		"              operator: \"Mask\"\n" +
		"              values:\n" + list("                ", []string{"2"}) + // MAY_WRITE
		g.actions("        ", "security_file_permission", true, false)
	if g.mode != ModeBlock {
		return out
	}
	if g.enf.Override["sys_openat"] {
		out += kprobe("sys_openat", true, "int", "string", "int") +
			g.workers("        ") +
			"          matchArgs:\n" +
			"            - index: 1\n" +
			"              operator: \"Prefix\"\n" +
			"              values:\n" + list("                ", roots) +
			"            - index: 2\n" +
			"              operator: \"Mask\"\n" +
			"              values:\n" + list("                ", []string{"67"}) + // O_WRONLY|O_RDWR|O_CREAT
			g.actions("        ", "sys_openat", false, false)
	}
	if g.enf.Override["sys_renameat2"] {
		out += kprobe("sys_renameat2", true, "int", "string", "int", "string") +
			g.workers("        ") +
			"          matchArgs:\n" +
			"            - index: 3\n" +
			"              operator: \"Prefix\"\n" +
			"              values:\n" + list("                ", roots) +
			g.actions("        ", "sys_renameat2", false, false)
	}
	return out
}

// BK-SL14: no SCTP and no AF_ALG socket, whatever the profile saw: both are
// kernel attack surface a web worker never needs. The syscall fails before
// the kernel autoloads their modules.
func (g gen) socket() string {
	fn, args := "sys_socket", []string{"int", "int", "int"}
	if !g.enf.Override[fn] {
		fn, args = "security_socket_create", []string{"int", "int", "int", "int"}
	}
	sel := func(idx int, val int) string {
		return g.workers("        ") +
			"          matchArgs:\n" +
			"            - index: " + strconv.Itoa(idx) + "\n" +
			"              operator: \"Equal\"\n" +
			"              values:\n" + list("                ", []string{strconv.Itoa(val)}) +
			g.actions("        ", fn, false, false)
	}
	return kprobe(fn, strings.HasPrefix(fn, "sys_"), args...) + sel(0, afALG) + sel(2, ipprotoSCT)
}

// BK-SL15: no kernel module load from the worker; autoload requests are
// recorded (the socket refusal stops the ones this class is known for).
func (g gen) module() string {
	return kprobe("security_kernel_module_request", false, "string") +
		g.workers("        ") + g.actions("        ", "security_kernel_module_request", true, false) +
		kprobe("sys_finit_module", true) +
		g.workers("        ") + g.actions("        ", "sys_finit_module", false, false) +
		kprobe("sys_init_module", true) +
		g.workers("        ") + g.actions("        ", "sys_init_module", false, false)
}

// BK-SL16: outbound IPv4 connections only to loopback and the destinations of
// the profile; DNS (port 53) is left to the resolver. At the syscall a
// refusal is EPERM for TCP and UDP alike. Without error injection there,
// tcp_connect records and never refuses.
func (g gen) egress() string {
	dst := uniq(append([]string{"127.0.0.0/8"}, g.p.Egress...))
	if !g.enf.Override["sys_connect"] {
		return kprobe("tcp_connect", false, "sock") +
			g.workers("        ") +
			"          matchArgs:\n" +
			"            - index: 0\n" +
			"              operator: \"NotDAddr\"\n" +
			"              values:\n" + list("                ", dst) +
			g.actions("        ", "tcp_connect", false, false)
	}
	return kprobe("sys_connect", true, "int", "sockaddr") +
		g.workers("        ") +
		"          matchArgs:\n" +
		"            - index: 1\n" +
		"              operator: \"Family\"\n" +
		"              values:\n" + list("                ", []string{"AF_INET"}) +
		"            - index: 1\n" +
		"              operator: \"NotSAddr\"\n" +
		"              values:\n" + list("                ", dst) +
		"            - index: 1\n" +
		"              operator: \"NotSPort\"\n" +
		"              values:\n" + list("                ", []string{"53"}) +
		g.actions("        ", "sys_connect", false, false)
}

// BK-SL31: every connection the worker accepts, with its peer, for learning
// and for the would-be refusals of the ingress lock. Never an action: the
// lock itself is the netfilter table (Ingress*Cmds).
func (g gen) ingress() string {
	return "    - call: \"inet_csk_accept\"\n" +
		"      syscall: false\n" +
		"      return: true\n" +
		"      returnArg:\n" +
		"        index: 0\n" +
		"        type: \"sock\"\n" +
		"      selectors:\n" +
		g.workers("        ") + g.actions("        ", "inet_csk_accept", true, false)
}

// Names returns the policy names of a set, sorted.
func (s *Set) Names() []string {
	var out []string
	for _, p := range s.Policies {
		out = append(out, p.Name)
	}
	sort.Strings(out)
	return out
}

// Summary is one line per policy for the operator.
func (s *Set) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "subject %s mode %s sha256 %s\n", s.Subject, s.Mode, s.SHA256)
	for _, p := range s.Policies {
		fmt.Fprintf(&b, "  %s\n", p.Name)
	}
	return b.String()
}
