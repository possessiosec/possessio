// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-tracer is the optional, privileged learning mode of the
// sensor (sensor-learn.md, S-0051, BK-AP01..BK-AP40), in the mold of the
// fence: Linux only, run as root, separate key and state, no listening
// socket. It puts the application runtime in an AppArmor profile in complain
// mode, adds auditd rules for exec, outbound connects and writes, reads what
// the host logs, and sends sets with counters to the collector; a shell
// started by the runtime is an alert at once. The console builds the
// positive profile and the command; an administrator applies the enforce
// profile here with "enforce". The tracer never restarts the application.
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"possessio/sensor/internal/agent"
	"possessio/sensor/internal/cli"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/fence"
	"possessio/sensor/internal/learn"
	"possessio/sensor/internal/spool"
	"possessio/sensor/internal/statefile"
	"possessio/sensor/internal/strictjson"
	"possessio/sensor/internal/tail"
	"possessio/sensor/internal/transport"
)

var version = "0.1.0-dev"

// SubjectConfig is one application process to learn.
type SubjectConfig struct {
	Name     string   `json:"name"`
	Exe      string   `json:"exe"`
	User     string   `json:"user"`
	Writable []string `json:"writable,omitempty"`
	Attach   string   `json:"attach,omitempty"` // path (default) or unit
}

// CollectorConfig is where envelopes go.
type CollectorConfig struct {
	URL        string `json:"url"`
	PinSHA256  string `json:"pin_sha256"`
	ClientCert string `json:"client_cert"`
	ClientKey  string `json:"client_key"`
}

// Config is the local, root-owned file. It shares nothing with the sensor's.
type Config struct {
	TracerID       string          `json:"tracer_id"`
	Host           string          `json:"host"`
	StateDir       string          `json:"state_dir"`
	KeyFile        string          `json:"key_file"`
	Collector      CollectorConfig `json:"collector"`
	Subjects       []SubjectConfig `json:"subjects"`
	AuditLog       string          `json:"audit_log,omitempty"`
	KernLog        string          `json:"kern_log,omitempty"`
	AppArmorDir    string          `json:"apparmor_dir,omitempty"`
	AuditRulesFile string          `json:"audit_rules_file,omitempty"`
	AllowSharedExe bool            `json:"allow_shared_exe,omitempty"`
	SpoolBytes     int64           `json:"spool_bytes,omitempty"`
}

const (
	defaultAuditLog   = "/var/log/audit/audit.log"
	defaultAppArmor   = "/etc/apparmor.d"
	defaultRulesFile  = "/etc/audit/rules.d/90-possessio-learn.rules"
	cycle             = 10 * time.Second
	batchEvery        = 5 * time.Minute // BK-AP14
	statusEvery       = 5 * time.Minute
	routinesEvery     = 24 * time.Hour
	heartbeatEvery    = 60 * time.Second
	itemsPerEnvelope  = 100
	alertsPerCycleMax = 50
	profileHeader     = "# possessio-tracer "
)

// Events the tracer sends (the collector and the console read them).
const (
	EventStatus  = "learn_status"
	EventObs     = "learn_obs"
	EventAlert   = "learn_alert"
	EventEnforce = "learn_enforce"
)

// Runner runs a host tool without a shell (fence.ExecRunner on a server).
type Runner interface {
	Run(argv []string) ([]byte, error)
}

// env is what the commands touch: replaced in tests.
type env struct {
	host   learn.Host
	runner Runner
	euid   func() int
	tools  map[string]string // apparmor_parser, auditctl → absolute path
	now    func() time.Time
}

func defaultEnv() env {
	tools := map[string]string{}
	var allowed []string
	for _, t := range []string{"apparmor_parser", "auditctl"} {
		for _, dir := range []string{"/sbin", "/usr/sbin"} {
			p := dir + "/" + t
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				tools[t] = p
				allowed = append(allowed, p)
				break
			}
		}
	}
	return env{host: learn.Host{Root: "/"}, runner: fence.ExecRunner{Allowed: allowed, Timeout: 60 * time.Second},
		euid: os.Geteuid, tools: tools, now: time.Now}
}

func (e env) tool(name string, args ...string) ([]byte, error) {
	p := e.tools[name]
	if p == "" {
		return nil, fmt.Errorf("%s not found in /sbin or /usr/sbin", name)
	}
	return e.runner.Run(append([]string{p}, args...))
}

func readConfig(path string) (Config, error) {
	var c Config
	raw, err := statefile.ReadCapped(path, 1<<20) // arquivo de configuração do root
	if err != nil {
		return c, err
	}
	if err := strictjson.Decode(raw, &c); err != nil {
		return c, fmt.Errorf("config: %v", err)
	}
	if c.TracerID == "" || c.Host == "" || c.StateDir == "" || c.KeyFile == "" {
		return c, errors.New("config: tracer_id, host, state_dir and key_file are required")
	}
	if !filepath.IsAbs(c.StateDir) || strings.Contains(c.StateDir, "..") {
		return c, errors.New("config: state_dir must be a clean absolute path")
	}
	if len(c.Subjects) == 0 || len(c.Subjects) > 8 {
		return c, errors.New("config: between 1 and 8 subjects")
	}
	if c.AuditLog == "" {
		c.AuditLog = defaultAuditLog
	}
	if c.AppArmorDir == "" {
		c.AppArmorDir = defaultAppArmor
	}
	if c.AuditRulesFile == "" {
		c.AuditRulesFile = defaultRulesFile
	}
	names := map[string]bool{}
	for _, s := range c.Subjects {
		if names[s.Name] {
			return c, fmt.Errorf("config: subject %s twice", s.Name)
		}
		names[s.Name] = true
		if s.Attach != "" && s.Attach != learn.AttachPath && s.Attach != learn.AttachUnit {
			return c, fmt.Errorf("config: subject %s: attach must be path or unit", s.Name)
		}
	}
	return c, nil
}

// subjects resolves the accounts to uids and validates each subject.
func subjects(c Config, h learn.Host) ([]learn.Subject, error) {
	var out []learn.Subject
	uids := passwd(h)
	for _, sc := range c.Subjects {
		uid, ok := uids[sc.User]
		if !ok {
			return nil, fmt.Errorf("subject %s: account %q not in /etc/passwd", sc.Name, sc.User)
		}
		s := learn.Subject{Name: sc.Name, Exe: sc.Exe, UID: uid, Writable: sc.Writable}
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("subject %s: %v", sc.Name, err)
		}
		out = append(out, s)
	}
	return out, nil
}

func passwd(h learn.Host) map[string]int {
	out := map[string]int{}
	b, err := statefile.ReadCapped(filepath.Join(h.Root, "etc", "passwd"), 4<<20) // /etc/passwd do host, só leitura
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 3 {
			continue
		}
		var n int
		if _, err := fmt.Sscanf(f[2], "%d", &n); err == nil {
			out[f[0]] = n
		}
	}
	return out
}

// learnState is what learn-start recorded.
type learnState struct {
	Started  time.Time         `json:"started"`
	AppArmor bool              `json:"apparmor"`
	Audit    bool              `json:"audit"`
	Profiles map[string]string `json:"profiles"` // subject → sha256 of the complain profile written
}

func statePath(c Config, name string) string { return filepath.Join(c.StateDir, filepath.Base(name)) }

// ourFile says whether a profile file was written by the tracer (BK-AP31: it
// never replaces a profile it did not create).
func ourFile(p string) (bool, error) {
	b, err := statefile.ReadCapped(p, 4<<20) // perfil em /etc/apparmor.d com o nome possessio.*
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return strings.HasPrefix(string(b), profileHeader) || strings.HasPrefix(string(b), "# possessio learned profile"), nil
}

// learnStart is BK-AP01..BK-AP06.
func learnStart(c Config, e env, noAudit, noAppArmor, acceptPanic bool, out *cli.Console) error {
	if e.euid() != 0 {
		return errors.New("learn-start needs root (BK-AP01)")
	}
	subs, err := subjects(c, e.host)
	if err != nil {
		return err
	}
	st := learnState{Started: e.now().UTC(), Profiles: map[string]string{}}
	useAA := !noAppArmor && e.host.AppArmorEnabled()
	if !noAppArmor && !useAA {
		if se := e.host.SELinux(); se != "" {
			out.Printf("AppArmor is not enabled; SELinux is %s. Learning goes on with auditd only; the SELinux equivalent is in sensor-learn.md section 9 and is not built yet.\n", se)
		} else {
			return errors.New("AppArmor is not enabled (/sys/module/apparmor/parameters/enabled); use --no-apparmor to learn with auditd only")
		}
	}
	for i, s := range subs {
		hs := e.host.State(s)
		switch hs.State {
		case learn.StateOtherProfile, learn.StateMixed:
			// BK-AP02: never weaken a confinement in force to learn.
			return fmt.Errorf("subject %s runs confined by %s; learning would weaken it (BK-AP02)", s.Name, hs.Label)
		}
		if hs.OtherUID > 0 && c.Subjects[i].Attach != learn.AttachUnit && !c.AllowSharedExe {
			return fmt.Errorf("subject %s: %d processes of %s run under other accounts and would share the profile; use attach \"unit\" or allow_shared_exe (BK-AP03)", s.Name, hs.OtherUID, s.Exe)
		}
	}
	if !noAudit {
		o, err := e.tool("auditctl", "-s")
		if err != nil {
			return fmt.Errorf("auditctl -s: %v (use --no-audit to learn with AppArmor only)", err)
		}
		as, err := learn.ParseAuditStatus(string(o))
		if err != nil {
			return err
		}
		if err := learn.CheckAudit(as, acceptPanic); err != nil {
			return err
		}
		rules, err := learn.AuditRules(runtime.GOARCH, subs)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(c.AuditRulesFile), 0o750); err != nil {
			return err
		}
		if err := statefile.Write(c.AuditRulesFile, []byte(rules)); err != nil {
			return err
		}
		if o, err := e.tool("auditctl", "-R", c.AuditRulesFile); err != nil {
			return fmt.Errorf("auditctl -R: %v: %s", err, strings.TrimSpace(string(o)))
		}
		st.Audit = true
		out.Printf("audit rules loaded from %s (persist through augenrules at boot)\n", c.AuditRulesFile)
	}
	if useAA {
		for i, s := range subs {
			text, err := learn.ComplainProfile(s, c.Subjects[i].Attach)
			if err != nil {
				return err
			}
			p := learn.ProfileFile(c.AppArmorDir, s)
			ok, err := ourFile(p)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%s exists and was not written by the tracer; refused (BK-AP31)", p)
			}
			if err := statefile.Write(p, []byte(text)); err != nil {
				return err
			}
			if o, err := e.tool("apparmor_parser", "-r", p); err != nil {
				return fmt.Errorf("apparmor_parser -r %s: %v: %s", p, err, strings.TrimSpace(string(o)))
			}
			sum := sha256.Sum256([]byte(text))
			st.Profiles[s.Name] = hex.EncodeToString(sum[:])
			hs := e.host.State(s)
			out.Printf("subject %s: complain profile %s loaded; state %s\n", s.Name, s.Profile(), hs.State)
			if hs.State == learn.StatePendingRestart {
				out.Printf("  the running process started before the profile: it applies at the next start of the application. Possessio never restarts it (BK-AP06).\n")
			}
			if c.Subjects[i].Attach == learn.AttachUnit {
				out.Printf("  attach unit: add to the unit a drop-in with\n    [Service]\n    AppArmorProfile=%s\n  then restart it when convenient.\n", s.Profile())
			}
		}
		st.AppArmor = true
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return err
	}
	return statefile.WriteJSON(statePath(c, "learn.json"), st)
}

// learnStop removes the rules and the complain profiles; an enforce profile
// applied by "enforce" stays (stopping learning never loosens).
func learnStop(c Config, e env, out *cli.Console) error {
	if e.euid() != 0 {
		return errors.New("learn-stop needs root")
	}
	subs, err := subjects(c, e.host)
	if err != nil {
		return err
	}
	if statefile.Exists(c.AuditRulesFile) {
		for _, k := range []string{learn.KeyExec, learn.KeyNet, learn.KeyWrite} {
			if o, err := e.tool("auditctl", "-D", "-k", k); err != nil {
				out.Printf("auditctl -D -k %s: %v: %s\n", k, err, strings.TrimSpace(string(o)))
			}
		}
		if err := statefile.Remove(c.AuditRulesFile); err != nil {
			return err
		}
		out.Printf("audit rules removed\n")
	}
	for _, s := range subs {
		p := learn.ProfileFile(c.AppArmorDir, s)
		b, err := statefile.ReadCapped(p, 4<<20) // perfil possessio.* escrito pelo tracer
		if err != nil {
			continue
		}
		if !strings.HasPrefix(string(b), profileHeader) || !strings.Contains(string(b), "flags=(complain)") {
			out.Printf("subject %s: %s is not the learning profile (enforce applied?); kept\n", s.Name, p)
			continue
		}
		if o, err := e.tool("apparmor_parser", "-R", p); err != nil {
			out.Printf("apparmor_parser -R %s: %v: %s\n", p, err, strings.TrimSpace(string(o)))
		}
		if err := statefile.Remove(p); err != nil {
			return err
		}
		out.Printf("subject %s: learning profile unloaded and removed\n", s.Name)
	}
	return statefile.Remove(statePath(c, "learn.json"))
}

// enforce applies the profile the console built, after the administrator
// downloaded it and checked its hash there (BK-AP30..BK-AP33).
func enforce(c Config, e env, subject, file, want, reason string, confirm func(string) bool, out *cli.Console) error {
	if e.euid() != 0 {
		return errors.New("enforce needs root")
	}
	subs, err := subjects(c, e.host)
	if err != nil {
		return err
	}
	var s *learn.Subject
	attach := ""
	for i := range subs {
		if subs[i].Name == subject {
			s, attach = &subs[i], c.Subjects[i].Attach
		}
	}
	if s == nil {
		return fmt.Errorf("subject %s not in the configuration", subject)
	}
	b, err := statefile.ReadCapped(file, 4<<20) // perfil baixado da console pelo administrador
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, strings.TrimSpace(want)) {
		e.queue(c, map[string]interface{}{"event": EventEnforce, "learn": map[string]interface{}{"subject": s.Name, "sha256": got, "result": "refused", "reason": "hash_mismatch"}})
		return fmt.Errorf("sha256 %s does not match the console's %s; nothing applied", got, want)
	}
	if err := learn.CheckEnforceProfile(*s, attach, string(b)); err != nil {
		e.queue(c, map[string]interface{}{"event": EventEnforce, "learn": map[string]interface{}{"subject": s.Name, "sha256": got, "result": "refused", "reason": "profile_check"}})
		return err
	}
	p := learn.ProfileFile(c.AppArmorDir, *s)
	ok, err := ourFile(p)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s was not written by the tracer; refused (BK-AP31)", p)
	}
	tmp := statePath(c, "candidate."+s.Profile())
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return err
	}
	if err := statefile.Write(tmp, b); err != nil {
		return err
	}
	// Parse only, never loaded: a profile the host's parser refuses never replaces the one in force.
	if o, err := e.tool("apparmor_parser", "-Q", "-K", tmp); err != nil {
		return fmt.Errorf("apparmor_parser refused the profile: %v: %s", err, strings.TrimSpace(string(o)))
	}
	hs := e.host.State(*s)
	out.Printf("subject %s: %d processes, state %s. The profile denies everything the learning did not see.\n", s.Name, hs.Procs, hs.State)
	if !confirm(s.Name) {
		return errors.New("not confirmed; nothing applied")
	}
	backup := ""
	if prev, err := statefile.ReadCapped(p, 4<<20); err == nil { // perfil atual, guardado para o rollback
		backup = statePath(c, "rollback."+s.Profile())
		if err := statefile.Write(backup, prev); err != nil {
			return err
		}
	}
	if err := statefile.Write(p, b); err != nil {
		return err
	}
	if o, err := e.tool("apparmor_parser", "-r", p); err != nil {
		if backup != "" {
			if prev, rerr := statefile.ReadCapped(backup, 4<<20); rerr == nil && statefile.Write(p, prev) == nil {
				_, _ = e.tool("apparmor_parser", "-r", p) // volta ao anterior; o erro relatado é o da carga nova
			}
		}
		e.queue(c, map[string]interface{}{"event": EventEnforce, "learn": map[string]interface{}{"subject": s.Name, "sha256": got, "result": "failed", "reason": "load"}})
		return fmt.Errorf("apparmor_parser -r: %v: %s", err, strings.TrimSpace(string(o)))
	}
	if err := statefile.Remove(tmp); err != nil {
		out.Printf("could not remove %s: %v\n", tmp, err)
	}
	e.queue(c, map[string]interface{}{"event": EventEnforce, "learn": map[string]interface{}{"subject": s.Name, "sha256": got, "result": "applied", "reason": capReason(reason), "by": "local_root"}})
	out.Printf("applied: %s in enforce (sha256 %s). Undo with: possessio-tracer rollback --config ... --subject %s\n", s.Profile(), got, s.Name)
	return nil
}

func capReason(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

// rollback puts back the profile that was in force before the last enforce.
func rollback(c Config, e env, subject string, out *cli.Console) error {
	if e.euid() != 0 {
		return errors.New("rollback needs root")
	}
	subs, err := subjects(c, e.host)
	if err != nil {
		return err
	}
	for _, s := range subs {
		if s.Name != subject {
			continue
		}
		backup := statePath(c, "rollback."+s.Profile())
		prev, err := statefile.ReadCapped(backup, 4<<20) // cópia guardada pelo enforce
		if err != nil {
			return fmt.Errorf("no rollback copy for %s: %v", s.Name, err)
		}
		p := learn.ProfileFile(c.AppArmorDir, s)
		if err := statefile.Write(p, prev); err != nil {
			return err
		}
		if o, err := e.tool("apparmor_parser", "-r", p); err != nil {
			return fmt.Errorf("apparmor_parser -r: %v: %s", err, strings.TrimSpace(string(o)))
		}
		if err := statefile.Remove(backup); err != nil {
			return err
		}
		e.queue(c, map[string]interface{}{"event": EventEnforce, "learn": map[string]interface{}{"subject": s.Name, "result": "rolled_back", "by": "local_root"}})
		out.Printf("subject %s: previous profile restored\n", s.Name)
		return nil
	}
	return fmt.Errorf("subject %s not in the configuration", subject)
}

// queue leaves an event for the running daemon to sign and send (the chain
// belongs to the daemon); a write failure is reported on the terminal only.
func (e env) queue(c Config, ev map[string]interface{}) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	dir := statePath(c, "outbox")
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	name := fmt.Sprintf("%020d.json", e.now().UnixNano())
	_ = statefile.Write(filepath.Join(dir, name), b) // sem o arquivo, a console não vê o enforce; o terminal já mostrou
}

// daemon is "run": it reads the logs and ships envelopes.
type daemon struct {
	cfg       Config
	e         env
	subs      []learn.Subject
	obs       *learn.Observer
	agg       learn.Aggregator
	tails     map[string]*tail.Tailer
	asm       map[string]*learn.Assembler
	sealer    *envelope.Sealer
	spool     *spool.Spool
	client    *transport.Client
	lastBatch time.Time
	lastState time.Time
	lastRout  time.Time
	lastBeat  time.Time
	errors    int64
	unread    map[string]bool
	seen      map[string]time.Time // last record time per log (BK-AP07)
}

func newDaemon(c Config, e env) (*daemon, error) {
	subs, err := subjects(c, e.host)
	if err != nil {
		return nil, err
	}
	pin, err := hex.DecodeString(c.Collector.PinSHA256)
	if err != nil || len(pin) != 32 {
		return nil, errors.New("config: pin_sha256 must be 64 hex characters")
	}
	key, err := agent.LoadKey(c.KeyFile)
	if err != nil {
		return nil, err
	}
	d := &daemon{cfg: c, e: e, subs: subs, tails: map[string]*tail.Tailer{}, asm: map[string]*learn.Assembler{},
		unread: map[string]bool{}, seen: map[string]time.Time{}}
	d.obs = &learn.Observer{Subjects: subs, Parent: e.host.Exe, Enforcing: map[string]bool{}}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	if c.Collector.URL != "" {
		cert, err := loadPair(c)
		if err != nil {
			return nil, err
		}
		d.client = transport.New(c.Collector.URL, cert, pin)
	}
	sp, err := spool.Open(statePath(c, "spool"), c.SpoolBytes)
	if err != nil {
		return nil, err
	}
	d.spool = sp
	var ch struct {
		Seq  uint64 `json:"seq"`
		Prev string `json:"prev"`
	}
	if statefile.ReadJSON(statePath(c, "chain.json"), &ch) == nil && ch.Seq > 0 {
		d.sealer = envelope.NewSealer(c.TracerID, key, ch.Seq, ch.Prev)
	} else {
		d.sealer = envelope.NewSealer(c.TracerID, key, 0, "")
		d.sealer.Restart = true
	}
	var ts map[string]tail.State
	fresh := statefile.ReadJSON(statePath(c, "tail.json"), &ts) != nil
	for _, p := range d.logs() {
		d.tails[p] = tail.New(p, ts[p])
		d.asm[p] = &learn.Assembler{}
		if fresh { // first run: start at the end; the past of the log is not this learning
			if err := d.tails[p].SkipToEnd(); err != nil {
				return nil, fmt.Errorf("start at the end of %s: %w", p, err)
			}
		}
	}
	return d, nil
}

func (d *daemon) logs() []string {
	ls := []string{d.cfg.AuditLog}
	if d.cfg.KernLog != "" {
		ls = append(ls, d.cfg.KernLog)
	}
	return ls
}

func (d *daemon) seal(kind string, payload interface{}, now time.Time) {
	w, err := d.sealer.Seal(kind, payload, now)
	if err != nil {
		d.errors++
		return
	}
	if err := d.spool.Put(w); err != nil {
		d.errors++
	}
	seq, prev := d.sealer.Position()
	if err := statefile.WriteJSON(statePath(d.cfg, "chain.json"), map[string]interface{}{"seq": seq, "prev": prev}); err != nil {
		d.errors++
	}
}

// tick reads the logs, raises alerts at once and ships batches on schedule.
func (d *daemon) tick(now time.Time) {
	states := map[string]tail.State{}
	alerts := 0
	for _, p := range d.logs() {
		lines, _, err := d.tails[p].Poll()
		d.unread[p] = err != nil
		if err != nil {
			d.errors++
		}
		a := d.asm[p]
		for _, l := range lines {
			if r, ok := learn.ParseLine(l.Text); ok {
				a.Add(r)
				d.seen[p] = now
			}
		}
		for _, ev := range a.Flush() {
			for _, r := range d.obs.Observe(ev) {
				d.agg.Add(r)
				for _, al := range r.Alerts {
					if alerts >= alertsPerCycleMax { // a flood is counted, never a reason to stop reading
						d.errors++
						continue
					}
					alerts++
					d.seal(envelope.KindEvent, map[string]interface{}{"event": EventAlert, "learn": map[string]interface{}{"alert": al}}, now)
				}
			}
		}
		states[p] = d.tails[p].State()
	}
	if err := statefile.WriteJSON(statePath(d.cfg, "tail.json"), states); err != nil {
		d.errors++
	}
	d.drainOutbox(now)
	if d.lastBatch.IsZero() || now.Sub(d.lastBatch) >= batchEvery {
		d.lastBatch = now
		for _, b := range d.agg.Drain() {
			for lo := 0; lo < len(b.Items) || lo == 0; lo += itemsPerEnvelope {
				hi := lo + itemsPerEnvelope
				if hi > len(b.Items) {
					hi = len(b.Items)
				}
				page := learn.Batch{Subject: b.Subject, Items: b.Items[lo:hi]}
				if lo == 0 {
					page.Dropped = b.Dropped
				}
				d.seal(envelope.KindEvent, map[string]interface{}{"event": EventObs, "learn": page}, now)
				if hi == len(b.Items) {
					break
				}
			}
		}
	}
	if d.lastState.IsZero() || now.Sub(d.lastState) >= statusEvery {
		d.lastState = now
		d.seal(envelope.KindEvent, map[string]interface{}{"event": EventStatus, "learn": d.status(now)}, now)
	}
	if d.lastBeat.IsZero() || now.Sub(d.lastBeat) >= heartbeatEvery {
		d.lastBeat = now
		d.seal(envelope.KindHeartbeat, agent.HeartbeatPayload{Version: version, Tier: "tracer", OS: runtime.GOOS, Arch: runtime.GOARCH,
			Errors: d.errors, Dropped: d.spool.Dropped(), Pending: d.spool.Len(), AnalysisMode: "none"}, now)
	}
	if d.client != nil {
		if _, err := transport.Flush(d.spool, d.client); err != nil {
			d.errors++
		}
	}
}

// status is BK-AP06 and BK-AP07: each subject's state, which collectors
// work, and the routines of the accounts (once a day).
func (d *daemon) status(now time.Time) map[string]interface{} {
	var ss []learn.SubjectState
	for i, s := range d.subs {
		st := d.e.host.State(s)
		st.Attach = learn.AttachPath
		if d.cfg.Subjects[i].Attach == learn.AttachUnit {
			st.Attach = learn.AttachUnit
		}
		d.obs.Enforcing[s.Name] = st.State == learn.StateEnforce
		ss = append(ss, st)
	}
	levels := map[string]string{}
	if d.e.host.AppArmorEnabled() {
		levels["apparmor"] = "enabled"
	} else {
		levels["apparmor"] = "lsm_disabled"
	}
	if se := d.e.host.SELinux(); se != "" {
		levels["selinux"] = se
	}
	for _, p := range d.logs() {
		k := "audit_log"
		if p == d.cfg.KernLog {
			k = "kern_log"
		}
		switch {
		case d.unread[p]:
			levels[k] = "unreadable"
		case d.seen[p].IsZero():
			levels[k] = "no_events"
		case now.Sub(d.seen[p]) > time.Hour:
			levels[k] = "silent_1h" // BK-AP07: never presumed to have come back
		default:
			levels[k] = "ok"
		}
	}
	out := map[string]interface{}{"host": d.cfg.Host, "subjects": ss, "levels": levels}
	if d.lastRout.IsZero() || now.Sub(d.lastRout) >= routinesEvery {
		d.lastRout = now
		var rs []map[string]interface{}
		for i, s := range d.subs {
			for _, r := range d.e.host.Routines(d.cfg.Subjects[i].User) {
				rs = append(rs, map[string]interface{}{"subject": s.Name, "source": r.Source, "schedule": r.Schedule, "command": r.Command})
			}
		}
		out["routines"] = rs
	}
	return out
}

// drainOutbox signs the events left by enforce and rollback.
func (d *daemon) drainOutbox(now time.Time) {
	dir := statePath(d.cfg, "outbox")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for i, n := range names {
		if i >= 20 {
			break
		}
		p := filepath.Join(dir, n)
		b, err := statefile.ReadCapped(p, 64<<10) // evento deixado pelo enforce, no diretório de estado
		var ev map[string]interface{}
		if err == nil && json.Unmarshal(b, &ev) == nil {
			d.seal(envelope.KindEvent, ev, now)
		} else {
			d.errors++
		}
		if statefile.Remove(p) != nil {
			d.errors++
		}
	}
}

func check(c Config, e env, out *cli.Console) error {
	subs, err := subjects(c, e.host)
	if err != nil {
		return err
	}
	rep := map[string]interface{}{"root": e.euid() == 0, "apparmor": e.host.AppArmorEnabled(), "selinux": e.host.SELinux(),
		"apparmor_parser": e.tools["apparmor_parser"], "auditctl": e.tools["auditctl"], "audit_log": statefile.Exists(c.AuditLog)}
	var ss []learn.SubjectState
	for _, s := range subs {
		ss = append(ss, e.host.State(s))
	}
	rep["subjects"] = ss
	if e.euid() == 0 && e.tools["auditctl"] != "" {
		if o, err := e.tool("auditctl", "-s"); err == nil {
			if as, err := learn.ParseAuditStatus(string(o)); err == nil {
				rep["audit_enabled"], rep["audit_failure"], rep["audit_lost"] = as.Enabled, as.Failure, as.Lost
				if err := learn.CheckAudit(as, false); err != nil {
					rep["audit_refusal"] = err.Error()
				}
			}
		}
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	out.Println(string(b))
	return nil
}

func printRules(c Config, e env, out *cli.Console) error {
	subs, err := subjects(c, e.host)
	if err != nil {
		return err
	}
	r, err := learn.AuditRules(runtime.GOARCH, subs)
	if err != nil {
		return err
	}
	out.Printf("# %s\n%s\n", c.AuditRulesFile, r)
	for i, s := range subs {
		p, err := learn.ComplainProfile(s, c.Subjects[i].Attach)
		if err != nil {
			return err
		}
		out.Printf("# %s\n%s\n", learn.ProfileFile(c.AppArmorDir, s), p)
	}
	return nil
}

const usage = `usage: possessio-tracer <command>
  version                                      print version and platform
  keygen --out FILE                            create the tracer's Ed25519 key
  check --config FILE                          what the host supports (read only)
  print-rules --config FILE                    the audit rules and the complain profile, without installing
  learn-start --config FILE [--no-audit] [--no-apparmor] [--accept-audit-panic]
                                               (root) load the complain profile and the audit rules
  learn-stop --config FILE                     (root) remove them; an enforce profile stays
  run --config FILE [--once]                   read the logs and send to the collector
  enforce --config FILE --subject S --profile FILE --sha256 HEX [--reason TEXT] [--yes]
                                               (root) apply the enforce profile from the console
  rollback --config FILE --subject S           (root) restore the profile in force before the last enforce
  shirudo <command>                            kernel containment of the web worker from the learned profile
                                               (possessio-tracer shirudo, for its commands)
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, defaultEnv())) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, e env) (code int) {
	cout, cerr := cli.New(stdout), cli.New(stderr)
	defer func() { code = cli.Exit(code, cout, cerr) }() // saída que falhou não passa por lida
	if len(args) == 0 {
		cerr.Print(usage)
		return 2
	}
	if args[0] == "shirudo" { // BK-SL01..BK-SL41: own flags, no tracer configuration
		return runShirudo(args[1:], stdout, stderr, e)
	}
	if runtime.GOOS != "linux" && args[0] != "version" && args[0] != "keygen" && args[0] != "print-rules" {
		cerr.Println("possessio-tracer runs on Linux only")
		return 1
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "configuration file")
	fail := func(err error) int {
		cerr.Println(err)
		return 1
	}
	switch args[0] {
	case "version":
		cout.Printf("possessio-tracer %s os=%s arch=%s go=%s\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return 0
	case "keygen":
		out := fs.String("out", "", "key file")
		if fs.Parse(args[1:]) != nil || *out == "" {
			return 2
		}
		pub, err := agent.Keygen(*out)
		if err != nil {
			return fail(err)
		}
		cout.Printf("public key: %s\n", base64.StdEncoding.EncodeToString(pub))
		return 0
	}
	noAudit := fs.Bool("no-audit", false, "learn with AppArmor only")
	noAA := fs.Bool("no-apparmor", false, "learn with auditd only")
	panicOK := fs.Bool("accept-audit-panic", false, "load rules on a host whose audit failure mode is 2")
	once := fs.Bool("once", false, "one cycle and exit")
	subject := fs.String("subject", "", "subject name")
	profile := fs.String("profile", "", "profile file downloaded from the console")
	sum := fs.String("sha256", "", "sha256 shown by the console")
	reason := fs.String("reason", "", "why (recorded)")
	yes := fs.Bool("yes", false, "do not ask")
	if fs.Parse(args[1:]) != nil || *cfgPath == "" {
		cerr.Print(usage)
		return 2
	}
	c, err := readConfig(*cfgPath)
	if err != nil {
		return fail(err)
	}
	switch args[0] {
	case "check":
		if err := check(c, e, cout); err != nil {
			return fail(err)
		}
	case "print-rules":
		if err := printRules(c, e, cout); err != nil {
			return fail(err)
		}
	case "learn-start":
		if err := learnStart(c, e, *noAudit, *noAA, *panicOK, cout); err != nil {
			return fail(err)
		}
	case "learn-stop":
		if err := learnStop(c, e, cout); err != nil {
			return fail(err)
		}
	case "enforce":
		if *subject == "" || *profile == "" || *sum == "" {
			cerr.Print(usage)
			return 2
		}
		confirm := func(name string) bool {
			if *yes {
				return true
			}
			cout.Printf("type the subject name (%s) to apply: ", name)
			var got string
			_, _ = fmt.Fscanln(stdin, &got) // resposta vazia ou ilegível é recusa
			return got == name
		}
		if err := enforce(c, e, *subject, *profile, *sum, *reason, confirm, cout); err != nil {
			return fail(err)
		}
	case "rollback":
		if *subject == "" {
			cerr.Print(usage)
			return 2
		}
		if err := rollback(c, e, *subject, cout); err != nil {
			return fail(err)
		}
	case "run":
		d, err := newDaemon(c, e)
		if err != nil {
			return fail(err)
		}
		d.tick(e.now())
		if *once {
			return 0
		}
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
		t := time.NewTicker(cycle)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return 0 // the complain profile and the rules stay; learn-stop removes them
			case <-t.C:
				d.tick(e.now())
			}
		}
	default:
		cerr.Print(usage)
		return 2
	}
	return 0
}

func loadPair(c Config) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(c.Collector.ClientCert, c.Collector.ClientKey)
	if err != nil {
		return cert, fmt.Errorf("config: client certificate: %v", err)
	}
	return cert, nil
}
