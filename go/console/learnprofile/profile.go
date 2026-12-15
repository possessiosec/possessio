// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package learnprofile

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Policy of readiness (BK-AP15..BK-AP18).
type Policy struct {
	WindowDays int // learning long enough to cover a monthly cycle; default 35
	QuietDays  int // no new item, no interruption; default 14
}

func (p Policy) norm() Policy {
	if p.WindowDays <= 0 {
		p.WindowDays = 35
	}
	if p.QuietDays <= 0 {
		p.QuietDays = 14
	}
	return p
}

// Decision on a flagged item (BK-AP23): a person includes it with a
// reason, or denies it. Without a decision the item stays out of the profile
// and the window is not ready.
type Decision struct {
	Include bool      `json:"include"`
	Reason  string    `json:"reason"`
	By      string    `json:"by"`
	At      time.Time `json:"at"`
}

// Decisions by tracer, subject and item key (cat + NUL + key).
type Decisions map[string]Decision

// DecisionKey names one item of one subject.
func DecisionKey(tracer, subject, cat, key string) string {
	return tracer + "\x00" + subject + "\x00" + cat + "\x00" + key
}

// Check is one line of the readiness list.
type Check struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Readiness of a subject (BK-AP15..BK-AP18).
type Readiness struct {
	Ready  bool    `json:"ready"`
	Checks []Check `json:"checks"`
}

// Flagged is an item that needs a person.
type Flagged struct {
	Cat      string    `json:"cat"`
	Key      string    `json:"key"`
	Flag     string    `json:"flag"`
	Count    int       `json:"count"`
	Decision *Decision `json:"decision,omitempty"`
}

// Result is what the console shows of a subject.
type Result struct {
	Readiness Readiness `json:"readiness"`
	Flagged   []Flagged `json:"flagged"`
	Unseen    []Routine `json:"unseen_routines"`
	Profile   string    `json:"profile"`
	SHA256    string    `json:"sha256"`
	Rules     int       `json:"rules"`
	Excluded  []string  `json:"excluded"` // items left out and why
}

func flagNeedsPerson(f string) bool {
	switch f {
	case "shell", "interpreter", "downloader", "exec_written", "unexpected_write":
		return true
	}
	return false
}

// Evaluate checks readiness and builds the profile.
func Evaluate(sub *Subject, dec Decisions, pol Policy, now time.Time) Result {
	pol = pol.norm()
	var r Result
	day := 24 * time.Hour
	add := func(id string, ok bool, detail string) {
		r.Readiness.Checks = append(r.Readiness.Checks, Check{ID: id, OK: ok, Detail: detail})
	}
	if !reName.MatchString(sub.Name) {
		add("name", false, "the subject name is not a valid profile name")
		return r
	}
	add("learning", sub.State == "learning", "every process of the subject runs in the complain profile (state "+sub.State+")")
	if sub.LearningSince.IsZero() {
		add("window", false, fmt.Sprintf("learning has not started; %d days needed", pol.WindowDays))
	} else {
		days := int(now.Sub(sub.LearningSince) / day)
		add("window", days >= pol.WindowDays, fmt.Sprintf("%d of %d days of learning", days, pol.WindowDays))
	}
	quiet := sub.LastNew.IsZero() || now.Sub(sub.LastNew) >= time.Duration(pol.QuietDays)*day
	add("quiet", quiet && len(sub.Items) > 0, fmt.Sprintf("no new item for %d days (last new %s)", pol.QuietDays, sub.LastNew.UTC().Format("2006-01-02")))
	interrupted := 0
	for _, t := range sub.Interruptions {
		if now.Sub(t) < time.Duration(pol.QuietDays)*day {
			interrupted++
		}
	}
	add("continuous", interrupted == 0 && !sub.Overflow, fmt.Sprintf("%d interruptions (collector lost, items dropped) in the last %d days", interrupted, pol.QuietDays))
	r.Unseen = unseenRoutines(sub)
	add("routines", len(r.Unseen) == 0, fmt.Sprintf("%d of %d scheduled jobs of the account not seen running", len(r.Unseen), len(sub.Routines)))
	keys := sortedKeys(sub)
	pending := 0
	for _, k := range keys {
		it := sub.Items[k]
		if !flagNeedsPerson(it.Flag) {
			continue
		}
		f := Flagged{Cat: it.Cat, Key: it.Key, Flag: it.Flag, Count: it.Count}
		if d, ok := dec[DecisionKey(sub.Tracer, sub.Name, it.Cat, it.Key)]; ok {
			d := d
			f.Decision = &d
		} else {
			pending++
		}
		r.Flagged = append(r.Flagged, f)
	}
	add("decisions", pending == 0, fmt.Sprintf("%d flagged items without a decision (shell, interpreter, download tool, write outside the expected)", pending))
	alerts := 0
	listed := map[string]bool{}
	for _, a := range sub.Alerts {
		if !strongAlert(a) {
			continue
		}
		k := DecisionKey(sub.Tracer, sub.Name, alertCat(a), alertKey(a))
		d, ok := dec[k]
		if !ok {
			alerts++
		}
		// An alert whose item never arrived (page dropped) still needs a
		// person, so it is listed with the flagged items.
		if _, seen := sub.Items[alertCat(a)+"\x00"+alertKey(a)]; !seen && !listed[k] {
			listed[k] = true
			f := Flagged{Cat: alertCat(a), Key: alertKey(a), Flag: a.Kind}
			if ok {
				d := d
				f.Decision = &d
			}
			r.Flagged = append(r.Flagged, f)
		}
	}
	add("alerts", alerts == 0, fmt.Sprintf("%d strong alerts not reviewed", alerts))
	r.Readiness.Ready = true
	for _, c := range r.Readiness.Checks {
		r.Readiness.Ready = r.Readiness.Ready && c.OK
	}
	r.Profile, r.Rules, r.Excluded = build(sub, dec, keys, now)
	sum := sha256.Sum256([]byte(r.Profile))
	r.SHA256 = hex.EncodeToString(sum[:])
	return r
}

func strongAlert(a Alert) bool {
	return a.Kind == "shell_exec" || a.Kind == "interpreter_exec" || a.Kind == "downloader_exec" || a.Kind == "exec_file_written"
}

// Decidable says whether a person can decide on cat/key of the subject: an
// item it reported, or the target of a strong alert (BK-AP23).
func Decidable(sub *Subject, cat, key string) bool {
	if _, ok := sub.Items[cat+"\x00"+key]; ok {
		return true
	}
	for _, a := range sub.Alerts {
		if strongAlert(a) && alertCat(a) == cat && alertKey(a) == key {
			return true
		}
	}
	return false
}

func alertCat(a Alert) string {
	if a.Kind == "exec_file_written" {
		return "file"
	}
	return "exec"
}

func alertKey(a Alert) string {
	if a.Kind == "exec_file_written" {
		return a.Path
	}
	return a.Exe
}

func sortedKeys(sub *Subject) []string {
	keys := make([]string, 0, len(sub.Items))
	for k := range sub.Items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// unseenRoutines: a job whose program (its first absolute path) never showed
// up as an exec of the subject's account (BK-AP16).
func unseenRoutines(sub *Subject) []Routine {
	var out []Routine
	for _, rt := range sub.Routines {
		prog := ""
		for _, f := range strings.Fields(rt.Command) {
			if strings.HasPrefix(f, "/") {
				prog = path.Clean(f)
				break
			}
		}
		if prog != "" {
			if _, ok := sub.Items["exec\x00"+prog]; ok {
				continue
			}
		}
		out = append(out, rt)
	}
	return out
}

var (
	reName   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	reDigits = regexp.MustCompile(`^[0-9]+$`)
	reUUID   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHex    = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reDated  = regexp.MustCompile(`[0-9]{4}[-_.]?[0-9]{2}[-_.]?[0-9]{2}`)
	// a path AppArmor can take literally once quoted: no glob, brace, quote, comma, hash or control character
	reSafe = regexp.MustCompile(`^/[^\x00-\x1f\x7f*?\[\]{}"^,#\\]*$`)
)

// noGeneralize: paths under these are kept exact (BK-AP26).
var noGeneralize = []string{"/etc/", "/root/", "/home/", "/boot/", "/proc/sys/"}

// generalize replaces variable segments by * and is shown next to the rule
// it produced (BK-AP26). The file name keeps its extension.
func generalize(p string) string {
	for _, pre := range noGeneralize {
		if strings.HasPrefix(p, pre) {
			return p
		}
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		base, ext := s, ""
		if i == len(segs)-1 {
			if j := strings.LastIndexByte(s, '.'); j > 0 {
				base, ext = s[:j], s[j:]
			}
		}
		switch {
		case reDigits.MatchString(base), reUUID.MatchString(base), reHex.MatchString(base):
			segs[i] = "*" + ext
		case reDated.MatchString(base) && i == len(segs)-1:
			segs[i] = reDated.ReplaceAllString(base, "*") + ext
		}
	}
	return strings.Join(segs, "/")
}

// collapse turns a directory with more than 50 distinct children into dir/*
// for the same access, never above the subject's own data (BK-AP26).
func collapse(rules map[string]string) map[string]string {
	children := map[string]map[string]bool{}
	for p := range rules {
		d := path.Dir(p)
		if children[d] == nil {
			children[d] = map[string]bool{}
		}
		children[d][p] = true
	}
	out := map[string]string{}
	for p, acc := range rules {
		d := path.Dir(p)
		if len(children[d]) > 50 && strings.Count(d, "/") >= 2 && !kept(d) {
			k := d + "/*"
			out[k] = mergeAccess(out[k], acc)
			continue
		}
		out[p] = mergeAccess(out[p], acc)
	}
	return out
}

func kept(d string) bool {
	for _, pre := range noGeneralize {
		if strings.HasPrefix(d+"/", pre) {
			return true
		}
	}
	return false
}

// Programs denied explicitly with audit, unless a person included them.
var denyExec = []string{"/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash", "/bin/busybox",
	"/usr/bin/python*", "/usr/bin/perl", "/usr/bin/php*", "/usr/bin/ruby*", "/usr/bin/curl", "/usr/bin/wget", "/bin/nc*", "/usr/bin/nc*",
	"/usr/bin/ncat", "/usr/bin/socat", "/usr/bin/telnet"}

// quote cita um caminho com espaço para o perfil AppArmor. reSafe já recusa aspas e barra invertida nos caminhos
// aprendidos, e mesmo assim as duas são escapadas (\" e \\, que o analisador do AppArmor entende dentro de aspas):
// um caminho nunca fecha a citação e vira regra.
func quote(p string) string {
	if strings.ContainsAny(p, " \t") {
		e := strings.ReplaceAll(p, `\`, `\\`)
		e = strings.ReplaceAll(e, `"`, `\"`)
		return `"` + e + `"`
	}
	return p
}

// build writes the positive profile: what the learning saw, generalized and
// decided, and nothing else (BK-AP25..BK-AP28).
func build(sub *Subject, dec Decisions, keys []string, now time.Time) (string, int, []string) {
	var caps, nets []string
	files := map[string]string{}
	execs := map[string]bool{}
	var excluded []string
	connects := map[string]bool{}
	for _, k := range keys {
		it := sub.Items[k]
		if flagNeedsPerson(it.Flag) {
			d, ok := dec[DecisionKey(sub.Tracer, sub.Name, it.Cat, it.Key)]
			if !ok || !d.Include {
				excluded = append(excluded, it.Cat+" "+it.Key+": "+it.Flag+" without inclusion")
				continue
			}
		}
		switch it.Cat {
		case "cap":
			if regexp.MustCompile(`^[a-z_]{2,32}$`).MatchString(it.Key) {
				caps = append(caps, it.Key)
			}
		case "net":
			if strings.HasPrefix(it.Key, "connect ") {
				if strings.Contains(it.Key, "[") {
					connects["inet6"] = true
				} else {
					connects["inet"] = true
				}
				continue
			}
			f := strings.Fields(it.Key)
			ok := len(f) >= 1 && len(f) <= 2
			for _, x := range f {
				ok = ok && regexp.MustCompile(`^[a-z0-9_]{2,16}$`).MatchString(x)
			}
			if ok {
				nets = append(nets, strings.Join(f, " "))
			} else {
				excluded = append(excluded, "net "+it.Key+": not a socket family")
			}
		case "exec":
			if !reSafe.MatchString(it.Key) {
				excluded = append(excluded, "exec "+it.Key+": not representable")
				continue
			}
			execs[it.Key] = true
		case "file":
			if !reSafe.MatchString(it.Key) {
				excluded = append(excluded, "file "+it.Key+": not representable")
				continue
			}
			acc := strings.Map(func(r rune) rune {
				if strings.ContainsRune("rwamlk", r) {
					return r
				}
				return -1
			}, it.Access)
			if acc == "" {
				continue
			}
			g := generalize(it.Key)
			files[g] = mergeAccess(files[g], acc)
		}
	}
	if len(nets) == 0 { // learned by auditd only: families from the destinations
		for _, fam := range []string{"inet", "inet6"} {
			if connects[fam] {
				nets = append(nets, fam+" stream", fam+" dgram")
			}
		}
	}
	files = collapse(files)
	var b strings.Builder
	rules := 0
	fmt.Fprintf(&b, "# possessio learned profile for subject %s on host %s\n", sub.Name, safeComment(sub.Host))
	// no build time: the same learning gives the same bytes, so the hash the
	// administrator saw stays valid until something learned changes
	fmt.Fprintf(&b, "# built by the console from %d observations; learning since %s.\n", len(sub.Items), sub.LearningSince.UTC().Format("2006-01-02"))
	b.WriteString("# Apply on the server with possessio-tracer enforce; it checks this file's sha256.\n")
	b.WriteString("#include <tunables/global>\n\n")
	head := "profile possessio." + sub.Name
	if sub.Attach != "unit" && reSafe.MatchString(sub.Exe) && !strings.ContainsAny(sub.Exe, " \t") {
		head += " " + sub.Exe
	}
	b.WriteString(head + " {\n  #include <abstractions/base>\n")
	if len(nets) > 0 {
		b.WriteString("  #include <abstractions/nameservice>\n")
	}
	sort.Strings(caps)
	for _, c := range uniq(caps) {
		fmt.Fprintf(&b, "  capability %s,\n", c)
		rules++
	}
	sort.Strings(nets)
	for _, n := range uniq(nets) {
		fmt.Fprintf(&b, "  network %s,\n", n)
		rules++
	}
	var fk []string
	for p := range files {
		fk = append(fk, p)
	}
	sort.Strings(fk)
	for _, p := range fk {
		fmt.Fprintf(&b, "  %s %s,\n", quote(p), files[p])
		rules++
	}
	var ek []string
	for p := range execs {
		ek = append(ek, p)
	}
	sort.Strings(ek)
	for _, p := range ek {
		fmt.Fprintf(&b, "  %s rix,\n", quote(p))
		rules++
	}
	for _, d := range denyExec {
		if execs[d] {
			continue
		}
		fmt.Fprintf(&b, "  audit deny %s x,\n", d)
	}
	b.WriteString("}\n")
	return b.String(), rules, excluded
}

func uniq(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func safeComment(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// Command is what the console gives the administrator (S-0051: the
// console checks and generates; it never writes to the
// server). The file name is the profile's; the hash is checked on the host.
func Command(sub *Subject, sha string, config string) string {
	if config == "" {
		config = "/etc/possessio-tracer/tracer.json"
	}
	return fmt.Sprintf("# 1. Download possessio.%[1]s from the console and copy it to the server.\n"+
		"# 2. As root on %[2]s:\n"+
		"possessio-tracer enforce --config %[3]s --subject %[1]s --profile ./possessio.%[1]s --sha256 %[4]s\n"+
		"# To undo (restores the learning profile):\n"+
		"possessio-tracer rollback --config %[3]s --subject %[1]s\n",
		sub.Name, safeComment(sub.Host), config, sha)
}
