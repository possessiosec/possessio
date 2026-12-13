// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"

	"possessio/sensor/internal/redact"
)

// Categories of an observation (BK-AP10).
const (
	CatExec = "exec" // a program the subject started
	CatFile = "file" // a path with the access letters seen (r, w, a, m, k, l, x)
	CatNet  = "net"  // a socket family and type (AppArmor) or a destination (auditd connect)
	CatCap  = "cap"  // a capability the subject used
)

// Sources of an observation: which collector saw it.
const (
	SourceAppArmor = "apparmor"
	SourceAudit    = "auditd"
)

// Flags on an item and kinds of an alert (BK-AP20..BK-AP23).
const (
	FlagShell           = "shell"            // a shell started by the subject
	FlagInterpreter     = "interpreter"      // a script interpreter started by the subject
	FlagDownloader      = "downloader"       // curl, wget and the like started by the subject
	FlagUnexpectedWrite = "unexpected_write" // a write outside the declared writable paths
	FlagExecWritten     = "exec_written"     // an executable or server page written outside them

	AlertShell       = "shell_exec"
	AlertInterpreter = "interpreter_exec"
	AlertDownloader  = "downloader_exec"
	AlertExecWritten = "exec_file_written"
	AlertDenied      = "enforce_denied" // a DENIED message once the profile is in enforce
)

// AuditKeys: the rules tag every record with one of these (rules.go).
const (
	KeyExec  = "possessio_learn_exec"
	KeyNet   = "possessio_learn_net"
	KeyWrite = "possessio_learn_write"
)

// Subject is the application process put under learning.
type Subject struct {
	Name     string   // short name; the AppArmor profile is "possessio.<name>"
	Exe      string   // absolute path of the runtime (for a JVM application, the java binary)
	UID      int      // the account the application runs as
	Writable []string // paths where writes are expected (logs, temp, uploads): prefixes
}

// Profile is the AppArmor profile name of the subject.
func (s Subject) Profile() string { return "possessio." + s.Name }

// Item is one observation with its counter.
type Item struct {
	Cat    string `json:"cat"`
	Key    string `json:"key"`
	Access string `json:"access,omitempty"`
	Source string `json:"source"`
	Flag   string `json:"flag,omitempty"`
	First  int64  `json:"first"`
	Last   int64  `json:"last"`
	Count  int    `json:"count"`
}

// Alert is raised at once, without waiting for the next batch (BK-AP20).
type Alert struct {
	Subject string `json:"subject"`
	Kind    string `json:"kind"`
	Exe     string `json:"exe,omitempty"`
	Argv    string `json:"argv,omitempty"` // redacted (BK-AP13)
	Parent  string `json:"parent,omitempty"`
	Path    string `json:"path,omitempty"`
	Source  string `json:"source"`
	Mode    string `json:"mode,omitempty"` // learning or enforce
	At      int64  `json:"at"`
}

// Default program classes (BK-AP21). Matched on the base name; versioned
// names (python3.6, perl5.22) match their family.
var (
	shells       = []string{"sh", "bash", "dash", "ash", "ksh", "zsh", "csh", "tcsh", "busybox"}
	interpreters = []string{"python", "perl", "ruby", "php", "node", "nodejs", "lua", "tclsh", "awk", "gawk", "mawk", "jrunscript", "jshell", "groovy"}
	downloaders  = []string{"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp", "scp", "sftp"}
)

// Classify returns the flag of a program started by the subject.
func Classify(exe string) string {
	b := path.Base(exe)
	if inFamily(b, shells) {
		return FlagShell
	}
	if inFamily(b, interpreters) {
		return FlagInterpreter
	}
	if inFamily(b, downloaders) {
		return FlagDownloader
	}
	return ""
}

func inFamily(base string, fam []string) bool {
	for _, f := range fam {
		if base == f {
			return true
		}
		if strings.HasPrefix(base, f) {
			rest := strings.TrimLeft(base[len(f):], "0123456789.")
			if rest == "" {
				return true
			}
		}
	}
	return false
}

// executableExt: written outside the writable paths, these become an alert.
var executableExt = map[string]bool{".jsp": true, ".jspx": true, ".jspf": true, ".class": true, ".jar": true, ".war": true,
	".php": true, ".phtml": true, ".phar": true, ".sh": true, ".py": true, ".pl": true, ".cgi": true, ".asp": true, ".aspx": true, ".so": true}

func alertFor(flag string) string {
	switch flag {
	case FlagShell:
		return AlertShell
	case FlagInterpreter:
		return AlertInterpreter
	case FlagDownloader:
		return AlertDownloader
	}
	return ""
}

// Observer turns audit events into items and alerts for its subjects.
type Observer struct {
	Subjects []Subject
	// Parent returns the executable of a running process (readlink of
	// /proc/<pid>/exe); "" when it is gone or unreadable.
	Parent func(pid int) string
	// Enforcing names subjects whose profile is already in enforce: their
	// DENIED messages are alerts, not learning.
	Enforcing map[string]bool
}

// Result of one event.
type Result struct {
	Subject string
	Items   []Item
	Alerts  []Alert
}

// Observe reads one event. Events of no subject return nothing.
func (o *Observer) Observe(e Event) []Result {
	var out []Result
	for _, avc := range e.All("AVC") {
		if r, ok := o.apparmor(avc); ok {
			out = append(out, r)
		}
	}
	if sc := e.First("SYSCALL"); sc != nil {
		if r, ok := o.syscall(e, *sc); ok {
			out = append(out, r)
		}
	}
	return out
}

func (o *Observer) bySubjectProfile(profile string) *Subject {
	for i := range o.Subjects {
		p := o.Subjects[i].Profile()
		if profile == p || strings.HasPrefix(profile, p+"//") {
			return &o.Subjects[i]
		}
	}
	return nil
}

func (o *Observer) byUID(uid string) *Subject {
	n, err := strconv.Atoi(uid)
	if err != nil {
		return nil
	}
	for i := range o.Subjects {
		if o.Subjects[i].UID == n {
			return &o.Subjects[i]
		}
	}
	return nil
}

// apparmor reads an AppArmor message of the subject's profile (BK-AP11).
func (o *Observer) apparmor(r Record) (Result, bool) {
	verdict := r.Str("apparmor")
	if verdict != "ALLOWED" && verdict != "DENIED" && verdict != "AUDIT" {
		return Result{}, false
	}
	s := o.bySubjectProfile(r.Str("profile"))
	if s == nil {
		return Result{}, false
	}
	at := r.Time()
	res := Result{Subject: s.Name}
	item := Item{Source: SourceAppArmor, First: at, Last: at, Count: 1}
	op := r.Str("operation")
	name := r.Str("name")
	mask := normMask(r.Str("requested_mask"))
	switch {
	case op == "exec":
		if !strings.HasPrefix(name, "/") {
			return Result{}, false
		}
		item.Cat, item.Key, item.Access, item.Flag = CatExec, path.Clean(name), "x", Classify(name)
		if k := alertFor(item.Flag); k != "" {
			res.Alerts = append(res.Alerts, Alert{Subject: s.Name, Kind: k, Exe: item.Key, Source: SourceAppArmor, At: at, Mode: mode(verdict)})
		}
	case op == "capable":
		cap := r.Str("capname")
		if cap == "" {
			return Result{}, false
		}
		item.Cat, item.Key = CatCap, cap
	case r.Fields["family"] != "":
		fam, typ := r.Str("family"), r.Str("sock_type")
		if fam == "" {
			return Result{}, false
		}
		item.Cat, item.Key = CatNet, strings.TrimSpace(fam+" "+typ)
	case strings.HasPrefix(name, "/") && mask != "":
		item.Cat, item.Key, item.Access = CatFile, path.Clean(name), mask
		o.flagWrite(s, &item, &res, at)
	default:
		return Result{}, false
	}
	if verdict == "DENIED" && o.Enforcing[s.Name] {
		res.Alerts = append(res.Alerts, Alert{Subject: s.Name, Kind: AlertDenied, Path: item.Key, Source: SourceAppArmor, At: at, Mode: "enforce"})
		return res, true // in enforce a denial is an alarm, not something to learn
	}
	res.Items = append(res.Items, item)
	return res, true
}

func mode(verdict string) string {
	if verdict == "DENIED" {
		return "enforce"
	}
	return "learning"
}

// normMask keeps AppArmor's file letters; create and delete are writes.
func normMask(m string) string {
	set := map[byte]bool{}
	for i := 0; i < len(m); i++ {
		switch c := m[i]; c {
		case 'r', 'w', 'a', 'm', 'k', 'l', 'x':
			set[c] = true
		case 'c', 'd':
			set['w'] = true
		}
	}
	return letters(set)
}

func letters(set map[byte]bool) string {
	var b []byte
	for _, c := range []byte("rwamklx") {
		if set[c] {
			b = append(b, c)
		}
	}
	return string(b)
}

// MergeAccess joins two access strings.
func MergeAccess(a, b string) string {
	set := map[byte]bool{}
	for _, s := range []string{a, b} {
		for i := 0; i < len(s); i++ {
			set[s[i]] = true
		}
	}
	return letters(set)
}

func (o *Observer) flagWrite(s *Subject, item *Item, res *Result, at int64) {
	if !strings.ContainsAny(item.Access, "wa") || Writable(s.Writable, item.Key) {
		return
	}
	item.Flag = FlagUnexpectedWrite
	if executableExt[strings.ToLower(path.Ext(item.Key))] {
		item.Flag = FlagExecWritten
		res.Alerts = append(res.Alerts, Alert{Subject: s.Name, Kind: AlertExecWritten, Path: item.Key, Source: item.Source, At: at, Mode: "learning"})
	}
}

// Writable says whether p is under one of the declared prefixes.
func Writable(prefixes []string, p string) bool {
	for _, w := range prefixes {
		w = path.Clean(w)
		if p == w || strings.HasPrefix(p, strings.TrimSuffix(w, "/")+"/") {
			return true
		}
	}
	return false
}

// syscall reads an auditd event tagged by the learning rules (BK-AP12).
func (o *Observer) syscall(e Event, sc Record) (Result, bool) {
	key := sc.Str("key")
	if key != KeyExec && key != KeyNet && key != KeyWrite {
		return Result{}, false
	}
	s := o.byUID(sc.Num("uid"))
	if s == nil {
		return Result{}, false
	}
	at := sc.Time()
	res := Result{Subject: s.Name}
	switch key {
	case KeyExec:
		if sc.Num("success") == "no" {
			return Result{}, false
		}
		exe := sc.Str("exe")
		if !strings.HasPrefix(exe, "/") {
			return Result{}, false
		}
		exe = path.Clean(exe)
		item := Item{Cat: CatExec, Key: exe, Access: "x", Source: SourceAudit, Flag: Classify(exe), First: at, Last: at, Count: 1}
		res.Items = append(res.Items, item)
		if k := alertFor(item.Flag); k != "" {
			ppid, _ := strconv.Atoi(sc.Num("ppid"))
			parent := ""
			if o.Parent != nil && ppid > 1 {
				parent = o.Parent(ppid)
			}
			// BK-AP20: started by the runtime itself, or by a process already gone
			// (a shell of the application account whose parent vanished is still shown).
			if parent == "" || path.Clean(parent) == path.Clean(s.Exe) {
				res.Alerts = append(res.Alerts, Alert{Subject: s.Name, Kind: k, Exe: exe, Argv: argv(e), Parent: parent, Source: SourceAudit, At: at, Mode: "learning"})
			}
		}
	case KeyNet:
		sa := e.First("SOCKADDR")
		if sa == nil {
			return Result{}, false
		}
		dst, ok := sockaddr(sa.Num("saddr"))
		if !ok {
			return Result{}, false
		}
		res.Items = append(res.Items, Item{Cat: CatNet, Key: "connect " + dst, Source: SourceAudit, First: at, Last: at, Count: 1})
	case KeyWrite:
		if sc.Num("success") == "no" {
			return Result{}, false
		}
		cwd := ""
		if c := e.First("CWD"); c != nil {
			cwd = c.Str("cwd")
		}
		seen := map[string]bool{}
		for _, p := range e.All("PATH") {
			if p.Num("nametype") == "PARENT" {
				continue
			}
			name := p.Str("name")
			if name == "" {
				continue
			}
			if !strings.HasPrefix(name, "/") {
				if cwd == "" {
					continue
				}
				name = path.Join(cwd, name)
			}
			name = path.Clean(name)
			if seen[name] {
				continue
			}
			seen[name] = true
			item := Item{Cat: CatFile, Key: name, Access: "w", Source: SourceAudit, First: at, Last: at, Count: 1}
			o.flagWrite(s, &item, &res, at)
			res.Items = append(res.Items, item)
		}
		if len(res.Items) == 0 && len(res.Alerts) == 0 {
			return Result{}, false
		}
	}
	return res, true
}

// argv joins the EXECVE arguments, redacted (BK-AP13), at most 512 bytes.
func argv(e Event) string {
	ex := e.First("EXECVE")
	if ex == nil {
		return ""
	}
	n, _ := strconv.Atoi(ex.Num("argc"))
	if n > 32 {
		n = 32
	}
	var parts []string
	for i := 0; i < n; i++ {
		parts = append(parts, ex.Str("a"+strconv.Itoa(i)))
	}
	return RedactArgv(parts)
}

// RedactArgv applies the sensor's log redaction and drops the value after
// options that carry secrets.
func RedactArgv(parts []string) string {
	parts = strings.Fields(strings.Join(parts, " ")) // "sh -c "mysql -pX"": the inner tokens too
	out := make([]string, 0, len(parts))
	hide := false
	for _, p := range parts {
		switch {
		case hide:
			out = append(out, "[REDACTED]")
			hide = false
		case strings.HasPrefix(p, "-p") && len(p) > 2 && !strings.HasPrefix(p, "--"):
			out = append(out, "-p[REDACTED]")
		case secretOpt(p):
			if i := strings.IndexByte(p, '='); i > 0 {
				out = append(out, p[:i+1]+"[REDACTED]")
			} else {
				out = append(out, p)
				hide = true
			}
		default:
			out = append(out, p)
		}
	}
	s := redact.Line(strings.Join(out, " "))
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}

func secretOpt(p string) bool {
	if !strings.HasPrefix(p, "-") {
		return false
	}
	l := strings.ToLower(p)
	if i := strings.IndexByte(l, '='); i > 0 {
		l = l[:i]
	}
	for _, w := range []string{"pass", "pwd", "secret", "token", "key"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return l == "-p"
}

// sockaddr decodes the hex sockaddr of a SOCKADDR record: AF_INET and
// AF_INET6 only (a local socket is not an outbound destination).
func sockaddr(h string) (string, bool) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) < 2 {
		return "", false
	}
	fam := binary.LittleEndian.Uint16(b[:2])
	switch {
	case fam == 2 && len(b) >= 8:
		port := binary.BigEndian.Uint16(b[2:4])
		ip := netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]})
		return netip.AddrPortFrom(ip, port).String(), port != 0
	case fam == 10 && len(b) >= 24:
		port := binary.BigEndian.Uint16(b[2:4])
		var a [16]byte
		copy(a[:], b[8:24])
		ip := netip.AddrFrom16(a).Unmap()
		return netip.AddrPortFrom(ip, port).String(), port != 0
	}
	return "", false
}

// Aggregator keeps the items seen since the last drain, per subject, capped
// (BK-AP14): beyond the cap new items are counted as dropped.
type Aggregator struct {
	Max     int
	items   map[string]map[string]*Item
	dropped map[string]int
}

// DefaultMaxItems per subject per batch.
const DefaultMaxItems = 5000

// Add merges a result's items.
func (a *Aggregator) Add(r Result) {
	if a.items == nil {
		a.items, a.dropped = map[string]map[string]*Item{}, map[string]int{}
	}
	m := a.items[r.Subject]
	if m == nil {
		m = map[string]*Item{}
		a.items[r.Subject] = m
	}
	max := a.Max
	if max <= 0 {
		max = DefaultMaxItems
	}
	for _, it := range r.Items {
		k := it.Cat + "\x00" + it.Key + "\x00" + it.Source
		cur := m[k]
		if cur == nil {
			if len(m) >= max {
				a.dropped[r.Subject]++
				continue
			}
			c := it
			m[k] = &c
			continue
		}
		cur.Count += it.Count
		cur.Access = MergeAccess(cur.Access, it.Access)
		if it.First < cur.First {
			cur.First = it.First
		}
		if it.Last > cur.Last {
			cur.Last = it.Last
		}
		if cur.Flag == "" || cur.Flag == FlagUnexpectedWrite && it.Flag == FlagExecWritten {
			cur.Flag = it.Flag
		}
	}
}

// Batch is what one learn_obs event carries for a subject.
type Batch struct {
	Subject string `json:"subject"`
	Items   []Item `json:"items"`
	Dropped int    `json:"dropped,omitempty"`
}

// Drain returns the batches and starts over. Items are sorted for a stable payload.
func (a *Aggregator) Drain() []Batch {
	var out []Batch
	names := make([]string, 0, len(a.items))
	for n := range a.items {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b := Batch{Subject: n, Dropped: a.dropped[n]}
		for _, it := range a.items[n] {
			b.Items = append(b.Items, *it)
		}
		sort.Slice(b.Items, func(i, j int) bool {
			if b.Items[i].Cat != b.Items[j].Cat {
				return b.Items[i].Cat < b.Items[j].Cat
			}
			if b.Items[i].Key != b.Items[j].Key {
				return b.Items[i].Key < b.Items[j].Key
			}
			return b.Items[i].Source < b.Items[j].Source
		})
		out = append(out, b)
	}
	a.items, a.dropped = nil, nil
	return out
}
