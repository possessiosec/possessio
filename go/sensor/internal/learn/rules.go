// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Attach modes of the AppArmor profile (BK-AP03).
const (
	AttachPath = "path" // the profile attaches to the runtime's path at exec
	AttachUnit = "unit" // no attachment; the unit names it (AppArmorProfile=)
)

// Validate checks a subject before anything is written for it.
func (s Subject) Validate() error {
	switch {
	case !nameRe.MatchString(s.Name):
		return errors.New("subject: name must be 1 to 32 of a-z, 0-9, _ and -, starting with a letter or digit")
	case !strings.HasPrefix(s.Exe, "/") || path.Clean(s.Exe) != s.Exe || strings.ContainsAny(s.Exe, " \t\n\"{}[]*?,#"):
		return errors.New("subject: exe must be a clean absolute path without spaces, quotes or globbing")
	case s.UID <= 0:
		return errors.New("subject: uid must be the application's account, never root (0)")
	}
	for _, w := range s.Writable {
		if w == "/" || !strings.HasPrefix(w, "/") || path.Clean(w) != strings.TrimSuffix(w, "/") {
			return fmt.Errorf("subject: writable %q must be a clean absolute path other than /", w)
		}
	}
	return nil
}

// syscall tables per audit architecture (BK-AP04). auditctl refuses a name
// the architecture does not have, so each table lists only real ones.
type archRules struct {
	arch    string // b64 or b32
	execve  []string
	connect string // "connect", or "socketcall" (a0=3 is SYS_CONNECT)
	openA1  bool   // open(2) exists: flags in a1
	writes  []string
}

var archTables = map[string][]archRules{
	"amd64": {
		{arch: "b64", execve: []string{"execve"}, connect: "connect", openA1: true,
			writes: []string{"creat", "rename", "renameat", "unlink", "unlinkat", "mkdir", "mkdirat", "link", "linkat", "symlink", "symlinkat", "truncate", "chmod", "fchmodat"}},
		{arch: "b32", execve: []string{"execve"}, connect: "socketcall", openA1: true,
			writes: []string{"creat", "rename", "renameat", "unlink", "unlinkat", "mkdir", "mkdirat", "link", "symlink", "truncate", "chmod", "fchmodat"}},
	},
	"386": {
		{arch: "b32", execve: []string{"execve"}, connect: "socketcall", openA1: true,
			writes: []string{"creat", "rename", "renameat", "unlink", "unlinkat", "mkdir", "mkdirat", "link", "symlink", "truncate", "chmod", "fchmodat"}},
	},
	"arm64": {
		{arch: "b64", execve: []string{"execve"}, connect: "connect", openA1: false,
			writes: []string{"renameat", "unlinkat", "mkdirat", "linkat", "symlinkat", "truncate", "fchmodat"}},
	},
	"arm": {
		{arch: "b32", execve: []string{"execve"}, connect: "connect", openA1: true,
			writes: []string{"creat", "rename", "renameat", "unlink", "unlinkat", "mkdir", "mkdirat", "link", "symlink", "truncate", "chmod", "fchmodat"}},
	},
}

// AuditRules returns the rules file for the subjects on an architecture
// (Go's GOARCH names). Only -a lines: it never touches the backlog, the
// failure mode or the enabled flag of the host's audit configuration.
func AuditRules(goarch string, subjects []Subject) (string, error) {
	tables, ok := archTables[goarch]
	if !ok {
		return "", fmt.Errorf("audit rules: architecture %s not supported", goarch)
	}
	var b strings.Builder
	b.WriteString("## possessio-tracer learning rules (sensor-learn.md, BK-AP04). Written by learn-start, removed by learn-stop.\n")
	b.WriteString("## Only rules: the backlog, the failure mode and -e are the administrator's.\n")
	seen := map[int]bool{}
	for _, s := range subjects {
		if err := s.Validate(); err != nil {
			return "", err
		}
		if seen[s.UID] {
			continue
		}
		seen[s.UID] = true
		uid := fmt.Sprintf("-F uid=%d", s.UID)
		for _, t := range tables {
			fmt.Fprintf(&b, "-a always,exit -F arch=%s -S %s %s -k %s\n", t.arch, strings.Join(t.execve, ","), uid, KeyExec)
			if t.connect == "socketcall" {
				fmt.Fprintf(&b, "-a always,exit -F arch=%s -S socketcall -F a0=3 %s -k %s\n", t.arch, uid, KeyNet)
			} else {
				fmt.Fprintf(&b, "-a always,exit -F arch=%s -S connect %s -k %s\n", t.arch, uid, KeyNet)
			}
			// Opens with write intent only (O_WRONLY or O_RDWR): reads stay with AppArmor.
			if t.openA1 {
				fmt.Fprintf(&b, "-a always,exit -F arch=%s -S open -F a1&3 %s -F success=1 -k %s\n", t.arch, uid, KeyWrite)
			}
			fmt.Fprintf(&b, "-a always,exit -F arch=%s -S openat -F a2&3 %s -F success=1 -k %s\n", t.arch, uid, KeyWrite)
			fmt.Fprintf(&b, "-a always,exit -F arch=%s -S %s %s -F success=1 -k %s\n", t.arch, strings.Join(t.writes, ","), uid, KeyWrite)
		}
	}
	return b.String(), nil
}

// AuditStatus is what "auditctl -s" reports that matters here.
type AuditStatus struct {
	Enabled int // 0 off, 1 on, 2 immutable
	Failure int // 0 silent, 1 printk, 2 panic
	Backlog int
	Lost    int
}

// ParseAuditStatus reads "auditctl -s" output (both the old one-line and the
// newer one-field-per-line forms).
func ParseAuditStatus(out string) (AuditStatus, error) {
	st := AuditStatus{Enabled: -1, Failure: -1}
	toks := strings.Fields(strings.NewReplacer("=", " ", ",", " ").Replace(out))
	for i := 0; i+1 < len(toks); i++ {
		n := -1
		if _, err := fmt.Sscanf(toks[i+1], "%d", &n); err != nil {
			continue
		}
		switch toks[i] {
		case "enabled":
			st.Enabled = n
		case "failure":
			st.Failure = n
		case "backlog":
			st.Backlog = n
		case "lost":
			st.Lost = n
		}
	}
	if st.Enabled < 0 || st.Failure < 0 {
		return st, errors.New("auditctl -s: enabled or failure missing")
	}
	return st, nil
}

// CheckAudit refuses a host where loading rules would be unsafe or useless
// (BK-AP05): audit off, rules locked until reboot, or a failure mode that
// panics the kernel when the backlog overflows.
func CheckAudit(st AuditStatus, acceptPanic bool) error {
	switch {
	case st.Enabled == 0:
		return errors.New("audit: disabled (enabled 0); turn auditd on first, or learn with AppArmor only (--no-audit)")
	case st.Enabled == 2:
		return errors.New("audit: rules are immutable until reboot (enabled 2); add the rules file and reboot, or learn with AppArmor only (--no-audit)")
	case st.Failure == 2 && !acceptPanic:
		return errors.New("audit: failure mode 2 panics the kernel when the backlog overflows; refused without --accept-audit-panic")
	}
	return nil
}

// ComplainProfile is the learning profile: complain mode allows everything
// and logs what its rules do not cover. abstractions/base is included so the
// log is about the application, and the enforce profile includes it too.
func ComplainProfile(s Subject, attach string) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	var head string
	switch attach {
	case AttachPath, "":
		head = fmt.Sprintf("profile %s %s flags=(complain) {", s.Profile(), s.Exe)
	case AttachUnit:
		head = fmt.Sprintf("profile %s flags=(complain) {", s.Profile())
	default:
		return "", errors.New("attach must be path or unit")
	}
	return "# possessio-tracer learning profile (complain) for subject " + s.Name + " (sensor-learn.md, BK-AP03).\n" +
		"# Written by learn-start and removed by learn-stop. The enforce profile comes from the console and is applied with possessio-tracer enforce.\n" +
		"#include <tunables/global>\n\n" + head + "\n  #include <abstractions/base>\n}\n", nil
}

// EnforceHeader is the only profile line an enforce profile may carry: the
// same attachment as the learning profile, without flags (BK-AP03, BK-AP32).
func EnforceHeader(s Subject, attach string) string {
	if attach == AttachUnit {
		return "profile " + s.Profile() + " {"
	}
	return "profile " + s.Profile() + " " + s.Exe + " {"
}

// ProfileFile is where the tracer keeps a subject's profile (BK-AP31: only
// files named possessio.*).
func ProfileFile(apparmorDir string, s Subject) string {
	return path.Join(apparmorDir, s.Profile())
}

// Label is a process's AppArmor confinement as /proc/<pid>/attr/current shows it.
type Label struct {
	Profile string // "" when unconfined
	Mode    string // enforce, complain, kill, unconfined
}

// ParseLabel reads "possessio.app (complain)", "unconfined" or "/usr/sbin/x (enforce)".
// An SELinux context (user:role:type:level) is returned as Mode "selinux".
func ParseLabel(raw string) Label {
	s := strings.TrimSpace(strings.TrimRight(raw, "\x00\n"))
	switch {
	case s == "" || s == "unconfined":
		return Label{Mode: "unconfined"}
	case strings.HasSuffix(s, ")"):
		if i := strings.LastIndex(s, " ("); i > 0 {
			return Label{Profile: s[:i], Mode: s[i+2 : len(s)-1]}
		}
	case strings.Count(s, ":") >= 3:
		return Label{Profile: s, Mode: "selinux"}
	}
	return Label{Profile: s, Mode: "enforce"}
}

// CheckEnforceProfile verifies a profile from the console before it is
// applied (BK-AP32): it names the subject's profile, is not in complain,
// declares no other profile or hat, and includes nothing outside the host's
// standard tunables and abstractions.
func CheckEnforceProfile(s Subject, attach, text string) error {
	want := EnforceHeader(s, attach)
	if len(text) > 4<<20 {
		return errors.New("profile: larger than 4 MiB")
	}
	header := 0
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		switch {
		case l == "" || strings.HasPrefix(l, "# ") || l == "#":
			continue
		case strings.HasPrefix(l, "#include"):
			inc := strings.TrimSpace(strings.TrimPrefix(l, "#include"))
			if inc != "<tunables/global>" && !strings.HasPrefix(inc, "<abstractions/") || strings.Contains(inc, "..") {
				return fmt.Errorf("profile: include %s not allowed", inc)
			}
		case strings.HasPrefix(l, "profile ") || strings.HasPrefix(l, "^") || strings.HasPrefix(l, "hat "):
			if l != want {
				// the attachment decides which processes the profile confines:
				// by path a shared runtime would confine every service using it
				return fmt.Errorf("profile: declares %q, only %q is allowed", l, want)
			}
			header++
		case strings.Contains(l, "change_profile") || strings.Contains(l, "change_hat") || strings.Contains(l, "->"):
			return fmt.Errorf("profile: %q leaves the profile; only ix is allowed for children", l)
		case allowsAll(l):
			// a profile edited by hand into one that confines nothing
			return fmt.Errorf("profile: %q allows everything of its kind; list what the application uses", l)
		case strings.HasSuffix(l, ",") && !strings.HasPrefix(l, "deny ") && !strings.HasPrefix(l, "audit deny "):
			if err := checkPerms(l); err != nil {
				return err
			}
		}
		if strings.Contains(l, "complain") {
			return errors.New("profile: complain flag in an enforce profile")
		}
	}
	if header != 1 {
		return errors.New("profile: exactly one profile block, named after the subject")
	}
	return nil
}

// allowsAll says whether an allow rule grants a whole class (BK-AP32):
// capability, network or file with no list, or a file rule on the whole tree
// (/**, /*, /{...}). The console never builds one; deny rules may be broad.
func allowsAll(l string) bool {
	if strings.HasPrefix(l, "deny ") || strings.HasPrefix(l, "audit deny ") {
		return false
	}
	f := strings.Fields(strings.TrimSuffix(l, ","))
	for len(f) > 0 && (f[0] == "audit" || f[0] == "owner" || f[0] == "allow") {
		f = f[1:]
	}
	if len(f) == 0 {
		return false
	}
	switch {
	case len(f) == 1 && (f[0] == "capability" || f[0] == "network" || f[0] == "file"):
		return true
	case f[0] == "file" && len(f) > 1:
		f = f[1:]
	}
	p := f[0]
	return p == "/*" || strings.HasPrefix(p, "/**") || strings.HasPrefix(p, "/{")
}

// checkPerms reads the permission token of a file rule ("/path perms,"):
// exec is allowed only as ix (inherit), never a transition that leaves the
// profile (px, Px, cx, Cx, ux, Ux, pix and their variants).
func checkPerms(l string) error {
	f := strings.Fields(strings.TrimSuffix(l, ","))
	if len(f) < 2 || !strings.HasPrefix(f[len(f)-2], "/") && !strings.HasPrefix(f[len(f)-2], "owner") {
		return nil // capability, network and other non-file rules
	}
	perm := f[len(f)-1]
	if strings.HasPrefix(f[0], "owner") && len(f) >= 3 {
		perm = f[len(f)-1]
	}
	rest := strings.Replace(perm, "ix", "", 1)
	for _, c := range rest {
		if !strings.ContainsRune("rwamlk", c) {
			return fmt.Errorf("profile: permission %q in %q; only r, w, a, m, l, k and ix are allowed", perm, l)
		}
	}
	return nil
}
