// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Host reads the host under Root ("/" on a server; a directory in tests).
// It only reads.
type Host struct{ Root string }

func (h Host) p(rel string) string { return filepath.Join(h.Root, filepath.FromSlash(rel)) }

func (h Host) read(rel string, max int64) string {
	f, err := os.Open(h.p(rel)) // arquivos do /proc, /sys e /etc do próprio host, só leitura
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }() // só leitura
	b, _ := io.ReadAll(io.LimitReader(f, max))
	return string(b)
}

// AppArmorEnabled reads /sys/module/apparmor/parameters/enabled.
func (h Host) AppArmorEnabled() bool {
	return strings.TrimSpace(h.read("/sys/module/apparmor/parameters/enabled", 8)) == "Y"
}

// SELinux returns "enforcing", "permissive" or "" (absent or disabled).
func (h Host) SELinux() string {
	switch strings.TrimSpace(h.read("/sys/fs/selinux/enforce", 8)) {
	case "1":
		return "enforcing"
	case "0":
		return "permissive"
	}
	return ""
}

// Proc is a running process of interest.
type Proc struct {
	PID   int    `json:"pid"`
	PPID  int    `json:"ppid"`
	UID   int    `json:"uid"`
	Exe   string `json:"exe"`
	Label Label  `json:"label"`
}

// Exe returns the executable of pid ("" when gone or unreadable). The
// kernel appends " (deleted)" to a replaced binary; that suffix is kept so a
// replaced runtime does not pass for the subject.
func (h Host) Exe(pid int) string {
	l, err := os.Readlink(h.p("/proc/" + strconv.Itoa(pid) + "/exe"))
	if err != nil {
		return ""
	}
	return l
}

// Procs lists processes whose executable is exe (all when exe is "").
func (h Host) Procs(exe string) []Proc {
	ents, err := os.ReadDir(h.p("/proc"))
	if err != nil {
		return nil
	}
	var out []Proc
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		x := h.Exe(pid)
		if x == "" || exe != "" && x != exe {
			continue
		}
		pr := Proc{PID: pid, Exe: x, UID: -1}
		st := h.read("/proc/"+e.Name()+"/status", 8192)
		for _, line := range strings.Split(st, "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "Uid:" {
				pr.UID, _ = strconv.Atoi(f[1])
			}
			if len(f) >= 2 && f[0] == "PPid:" {
				pr.PPID, _ = strconv.Atoi(f[1])
			}
		}
		pr.Label = ParseLabel(h.read("/proc/"+e.Name()+"/attr/current", 512))
		out = append(out, pr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// Subject states the tracer reports (BK-AP06).
const (
	StateLearning       = "learning"        // every process of the subject runs in the complain profile
	StatePendingRestart = "pending_restart" // the profile is loaded; the running process started before it
	StateEnforce        = "enforce"         // the subject runs in the profile in enforce
	StateNotRunning     = "not_running"
	StateOtherProfile   = "other_profile" // confined by a profile that is not ours: learning refused (BK-AP02)
	StateMixed          = "mixed"         // processes in different states
)

// SubjectState summarises the processes of a subject.
type SubjectState struct {
	Name     string `json:"name"`
	Exe      string `json:"exe"`
	UID      int    `json:"uid"`
	State    string `json:"state"`
	Procs    int    `json:"procs"`
	Label    string `json:"label,omitempty"`
	Attach   string `json:"attach,omitempty"`          // path or unit: the console builds the enforce header the same way (BK-AP32)
	OtherUID int    `json:"other_uid_procs,omitempty"` // processes of the same runtime under another account
}

// State of a subject from its processes.
func (h Host) State(s Subject) SubjectState {
	st := SubjectState{Name: s.Name, Exe: s.Exe, UID: s.UID, State: StateNotRunning}
	states := map[string]bool{}
	for _, p := range h.Procs(s.Exe) {
		if p.UID != s.UID {
			st.OtherUID++
			continue
		}
		st.Procs++
		st.Label = p.Label.Profile + " (" + p.Label.Mode + ")"
		switch {
		case p.Label.Profile == s.Profile() && p.Label.Mode == "complain":
			states[StateLearning] = true
		case p.Label.Profile == s.Profile() && p.Label.Mode == "enforce":
			states[StateEnforce] = true
		case p.Label.Mode == "unconfined":
			states[StatePendingRestart] = true
		default:
			states[StateOtherProfile] = true
		}
	}
	switch len(states) {
	case 0:
	case 1:
		for k := range states {
			st.State = k
		}
	default:
		st.State = StateMixed
	}
	return st
}

// Routine is a scheduled job of the subject's account (BK-AP16): a rare
// path the learning window must see run.
type Routine struct {
	Source   string `json:"source"`
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
}

// Routines reads, without changing anything, the crontabs that run as the
// account: its user crontab and system crontabs with a user column.
func (h Host) Routines(user string) []Routine {
	var out []Routine
	if user == "" {
		return nil
	}
	for _, dir := range []string{"/var/spool/cron/crontabs", "/var/spool/cron"} {
		out = append(out, cronFile(h, path.Join(dir, user), user, false)...)
	}
	out = append(out, cronFile(h, "/etc/crontab", user, true)...)
	if ents, err := os.ReadDir(h.p("/etc/cron.d")); err == nil {
		for _, e := range ents {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), "~") {
				continue
			}
			out = append(out, cronFile(h, "/etc/cron.d/"+e.Name(), user, true)...)
		}
	}
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

func cronFile(h Host, rel, user string, userColumn bool) []Routine {
	b := h.read(rel, 64<<10)
	if b == "" {
		return nil
	}
	var out []Routine
	sc := bufio.NewScanner(bytes.NewBufferString(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) > 0 && strings.Contains(f[0], "=") && !strings.HasPrefix(f[0], "@") {
			continue // VAR=value
		}
		var sched string
		var rest []string
		if strings.HasPrefix(f[0], "@") {
			sched, rest = f[0], f[1:]
		} else if len(f) >= 6 {
			sched, rest = strings.Join(f[:5], " "), f[5:]
		} else {
			continue
		}
		if userColumn {
			if len(rest) < 2 || rest[0] != user {
				continue
			}
			rest = rest[1:]
		}
		cmd := strings.Join(rest, " ")
		if len(cmd) > 256 {
			cmd = cmd[:256]
		}
		out = append(out, Routine{Source: rel, Schedule: sched, Command: RedactArgv(strings.Fields(cmd))})
	}
	return out
}

// UserName returns the account name of uid from /etc/passwd ("" when absent).
func (h Host) UserName(uid int) string {
	for _, l := range strings.Split(h.read("/etc/passwd", 1<<20), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 3 && f[2] == strconv.Itoa(uid) {
			return f[0]
		}
	}
	return ""
}
