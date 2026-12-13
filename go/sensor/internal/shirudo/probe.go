// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package shirudo

import (
	"strconv"
	"strings"
)

// Levels a host can get (BK-SL03).
const (
	LevelEBPF     = "ebpf"     // Tetragon policies plus the netfilter ingress lock
	LevelFallback = "fallback" // no eBPF here: sensor and fence as before, plus the netfilter ingress lock
)

// FS is what the probe reads: replaced in tests. A missing file is an error.
type FS interface {
	ReadFile(name string) ([]byte, error)
	Exists(name string) bool
}

// Probe is what the host offers, from files only (BK-SL03). It never loads a
// program: the positive check is the Tetragon agent answering (Status).
type Probe struct {
	Kernel   string          `json:"kernel"`
	Major    int             `json:"major"`
	Minor    int             `json:"minor"`
	BTF      bool            `json:"btf"`
	Tetragon bool            `json:"tetragon"`
	Override map[string]bool `json:"override"`
	Level    string          `json:"level"`
	Reasons  []string        `json:"reasons,omitempty"`
}

// Hooks whose block action is decided by the error-injection list.
var overrideHooks = []string{
	"security_bprm_creds_for_exec", "sys_openat", "sys_renameat2", "sys_socket",
	"sys_connect", "sys_finit_module", "sys_init_module",
}

// RunProbe reads the kernel release, BTF, the error-injection list and the
// Tetragon agent's presence (its binary and its socket directory).
func RunProbe(fs FS, tetragonPaths []string) Probe {
	p := Probe{Override: map[string]bool{}}
	if b, err := fs.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		p.Kernel = strings.TrimSpace(string(b))
		p.Major, p.Minor = kernelVersion(p.Kernel)
	}
	p.BTF = fs.Exists("/sys/kernel/btf/vmlinux")
	for _, t := range tetragonPaths {
		if fs.Exists(t) {
			p.Tetragon = true
		}
	}
	if b, err := fs.ReadFile("/sys/kernel/debug/error_injection/list"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			k := syscallKey(f[0])
			for _, h := range overrideHooks {
				if k == h {
					p.Override[h] = true
				}
			}
		}
	}
	switch {
	case p.Major == 0:
		p.Reasons = append(p.Reasons, "kernel_unknown")
	case p.Major < 5 || (p.Major == 5 && p.Minor < 8):
		p.Reasons = append(p.Reasons, "kernel_below_5.8")
	}
	if !p.BTF {
		p.Reasons = append(p.Reasons, "no_btf")
	}
	if !p.Tetragon {
		p.Reasons = append(p.Reasons, "no_tetragon")
	}
	p.Level = LevelEBPF
	if len(p.Reasons) > 0 {
		p.Level = LevelFallback
	}
	return p
}

// syscallKey maps the per-architecture syscall entry names to sys_<name>.
func syscallKey(fn string) string {
	for _, pre := range []string{"__arm64_sys_", "__x64_sys_", "__ia32_sys_", "__se_sys_", "__do_sys_"} {
		if strings.HasPrefix(fn, pre) {
			return "sys_" + strings.TrimPrefix(fn, pre)
		}
	}
	return fn
}

func kernelVersion(rel string) (int, int) {
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	if i := strings.IndexFunc(minStr, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		minStr = minStr[:i]
	}
	mi, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return 0, 0
	}
	return maj, mi
}

// Enforcement returns the block actions the probe allows.
func (p Probe) Enforcement() Enforcement { return Enforcement{Override: p.Override} }

// Explain is the sentence the operator reads (BK-SL03): on a fallback host
// it says plainly that post-exploitation containment is not in the kernel.
func (p Probe) Explain() string {
	if p.Level == LevelEBPF {
		e := p.Enforcement()
		var on, rec []string
		for _, r := range []string{ReasonExec, ReasonWebWrite, ReasonSocket, ReasonModule, ReasonEgress} {
			if e.Refuses(r) {
				on = append(on, r)
			} else {
				rec = append(rec, r)
			}
		}
		s := "kernel " + p.Kernel + " with BTF and Tetragon: post-exploitation containment by eBPF; ingress lock by netfilter" +
			"; block refuses " + strings.Join(on, ", ") + " (exec by killing the child, the rest with EPERM)"
		if len(rec) > 0 {
			s += "; only records " + strings.Join(rec, ", ") + " (no error injection on those syscalls)"
		}
		return s
	}
	return "kernel " + p.Kernel + " cannot run the eBPF containment (" + strings.Join(p.Reasons, ", ") +
		"): this host stays protected by the sensor (detection) and the fence, as before; only the netfilter ingress " +
		"lock applies. Exec, writes, sockets, modules and outbound connections of an exploited worker are not refused here."
}
