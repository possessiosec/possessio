// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-heal is the optional, privileged web root healer of
// host-containment.md (S-0037, BK-N220..N243). It shares no process, key or
// state with the sensor or the fence. It pulls signed commands, never
// listens on a socket, writes only inside the declared web roots and its
// quarantine, and runs nothing it restores or quarantines.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"possessio/sensor/internal/agent"
	"possessio/sensor/internal/cli"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/fim"
	"possessio/sensor/internal/heal"
	"possessio/sensor/internal/signed"
	"possessio/sensor/internal/spool"
	"possessio/sensor/internal/statefile"
	"possessio/sensor/internal/strictjson"
	"possessio/sensor/internal/transport"
)

var version = "0.1.0-dev"

// RootConfig is one declared web root.
type RootConfig struct {
	Path              string   `json:"path"`
	Mutable           []string `json:"mutable,omitempty"`
	MutableExecutable bool     `json:"mutable_executable,omitempty"`
}

// CollectorConfig is where envelopes go, commands and lists come from.
type CollectorConfig struct {
	URL         string `json:"url"`
	CommandsURL string `json:"commands_url"`
	ListsURL    string `json:"lists_url"`
	PinSHA256   string `json:"pin_sha256"`
	ClientCert  string `json:"client_cert"`
	ClientKey   string `json:"client_key"`
}

// Config is the local, root-owned file. It shares nothing with the sensor's
// or the fence's.
type Config struct {
	HealID         string            `json:"heal_id"`
	Host           string            `json:"host"`
	StateDir       string            `json:"state_dir"`
	QuarantineDir  string            `json:"quarantine_dir"`
	KeyFile        string            `json:"key_file"`
	Operators      map[string]string `json:"operators"`
	RequiredFreeze int               `json:"required_freeze,omitempty"`
	RequiredThaw   int               `json:"required_thaw,omitempty"`
	Roots          []RootConfig      `json:"roots"`
	Collector      CollectorConfig   `json:"collector"`
	PollSeconds    int               `json:"poll_seconds,omitempty"`
	CycleSeconds   int               `json:"cycle_seconds,omitempty"`
	MaxActions     int               `json:"max_actions,omitempty"`
	QuotaFiles     int64             `json:"quarantine_quota_files,omitempty"`
	SpoolBytes     int64             `json:"spool_bytes,omitempty"`
}

const (
	defaultPoll   = 30 * time.Second
	defaultCycle  = 10 * time.Second // BK-N233: at least every 10 s
	heartbeatGap  = 60 * time.Second
	thawRequest   = "thaw.request"
	maxCommands   = 20
	defaultQuota  = 1000
	maxListFetch  = heal.MaxListBytes
	clientTimeout = 30 * time.Second
)

type daemon struct {
	cfg       Config
	ctl       *heal.Controller
	sealer    *envelope.Sealer
	spool     *spool.Spool
	client    *transport.Client
	lastBeat  time.Time
	lastAlarm int64
	errors    int64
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
	return c, nil
}

func https(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// lists keeps the good lists as files of the state directory, by hash, and
// fetches new ones from the collector with the pinned client.
type lists struct {
	dir    string
	base   string
	client *http.Client
}

func (l lists) path(sha string) (string, error) {
	if b, err := hex.DecodeString(sha); err != nil || len(b) != 32 {
		return "", errors.New("not a sha256")
	}
	return filepath.Join(l.dir, sha+".json"), nil
}

func (l lists) Fetch(sha string) ([]byte, error) {
	if _, err := l.path(sha); err != nil {
		return nil, err
	}
	resp, err := l.client.Get(strings.TrimSuffix(l.base, "/") + "/" + sha)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // corpo lido até o limite
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("lists: %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxListFetch+1))
	if err != nil || len(b) > maxListFetch {
		return nil, errors.New("lists: too large or unreadable")
	}
	return b, nil
}

func (l lists) Load(sha string) ([]byte, error) {
	p, err := l.path(sha)
	if err != nil {
		return nil, err
	}
	return statefile.ReadCapped(p, maxListFetch) // arquivo do diretório de estado, nome = sha256 validado
}

func (l lists) Save(sha string, b []byte) error {
	p, err := l.path(sha)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return err
	}
	return statefile.Write(p, b)
}

func absClean(p, what string) (string, error) {
	for _, part := range strings.Split(filepath.ToSlash(p), "/") {
		if part == ".." {
			return "", fmt.Errorf("config: %s must not contain parent (dot-dot) elements", what)
		}
	}
	c := filepath.Clean(p)
	if !filepath.IsAbs(c) {
		return "", fmt.Errorf("config: %s must be an absolute path", what)
	}
	return c, nil
}

// newFS is replaced in tests on systems without the Linux implementation.
var newFS = heal.NewFS

// prepare is replaced in tests.
var prepare = heal.PrepareQuarantine

func newDaemonFromFile(path string) (*daemon, error) {
	c, err := readConfig(path)
	if err != nil {
		return nil, err
	}
	switch {
	case c.HealID == "" || c.Host == "" || c.StateDir == "" || c.KeyFile == "" || c.QuarantineDir == "":
		return nil, errors.New("config: heal_id, host, state_dir, quarantine_dir and key_file are required")
	case !https(c.Collector.URL) || !https(c.Collector.CommandsURL) || !https(c.Collector.ListsURL):
		return nil, errors.New("config: collector url, commands_url and lists_url must be https")
	case c.CycleSeconds < 0 || c.CycleSeconds > 10:
		return nil, errors.New("config: cycle_seconds must be between 1 and 10 (BK-N233)")
	}
	if c.StateDir, err = absClean(c.StateDir, "state_dir"); err != nil {
		return nil, err
	}
	if c.QuarantineDir, err = absClean(c.QuarantineDir, "quarantine_dir"); err != nil {
		return nil, err
	}
	var roots []heal.Root
	for _, r := range c.Roots {
		roots = append(roots, heal.Root{Path: r.Path, Mutable: r.Mutable, MutableExecutable: r.MutableExecutable})
	}
	if err := heal.CheckLayout(roots, c.QuarantineDir, c.StateDir); err != nil {
		return nil, err
	}
	ops := map[string]ed25519.PublicKey{}
	for id, b64 := range c.Operators {
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("config: operator %s: not a raw Ed25519 public key", id)
		}
		ops[id] = b
	}
	pin, err := hex.DecodeString(c.Collector.PinSHA256)
	if err != nil || len(pin) != 32 {
		return nil, errors.New("config: pin_sha256 must be 64 hex characters")
	}
	key, err := agent.LoadKey(c.KeyFile)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(c.Collector.ClientCert, c.Collector.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("config: client certificate: %v", err)
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	if err := prepare(c.QuarantineDir, roots); err != nil {
		return nil, err
	}
	fs, err := newFS(c.QuarantineDir)
	if err != nil {
		return nil, err
	}
	client := transport.New(c.Collector.URL, cert, pin)
	hc := *client.HTTP()
	hc.Timeout = clientTimeout
	eng := &heal.Engine{FS: fs, Store: heal.DirStore{Dir: filepath.Join(c.StateDir, "good")}, Roots: roots, Budget: heal.Budget{MaxActions: c.MaxActions}}
	var st heal.State
	_ = readJSON(filepath.Join(c.StateDir, "state.json"), &st) // ausente no primeiro início: sem lista, sem congelamento
	ctl, err := heal.New(heal.Policy{Host: c.Host, Operators: ops, RequiredFreeze: c.RequiredFreeze, RequiredThaw: c.RequiredThaw},
		eng, lists{dir: filepath.Join(c.StateDir, "lists"), base: c.Collector.ListsURL, client: &hc}, st)
	if err != nil {
		return nil, err
	}
	sp, err := spool.Open(filepath.Join(c.StateDir, "spool"), c.SpoolBytes)
	if err != nil {
		return nil, err
	}
	d := &daemon{cfg: c, ctl: ctl, spool: sp, client: client, lastAlarm: st.Quarantined}
	var ch struct {
		Seq  uint64 `json:"seq"`
		Prev string `json:"prev"`
	}
	if readJSON(filepath.Join(c.StateDir, "chain.json"), &ch) == nil && ch.Seq > 0 {
		d.sealer = envelope.NewSealer(c.HealID, key, ch.Seq, ch.Prev)
	} else {
		d.sealer = envelope.NewSealer(c.HealID, key, 0, "")
		d.sealer.Restart = true
	}
	return d, nil
}

func (d *daemon) state(name string) string { return filepath.Join(d.cfg.StateDir, filepath.Base(name)) }

func (d *daemon) record(r heal.Report, now time.Time) {
	if b, err := json.Marshal(map[string]interface{}{"at": now.UTC().Format(time.RFC3339), "report": r}); err == nil {
		// Trilha local de auditoria (BK-N251): falha de escrita conta como erro e vai no próximo heartbeat.
		if statefile.Append(d.state("audit.log"), b) != nil {
			d.errors++
		}
	}
	d.seal(envelope.KindEvent, r, now)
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
	if err := writeJSON(d.state("chain.json"), map[string]interface{}{"seq": seq, "prev": prev}); err != nil {
		d.errors++
	}
}

func (d *daemon) persist() {
	if err := writeJSON(d.state("state.json"), d.ctl.State()); err != nil {
		d.errors++
	}
}

// thawIfRequested honours a local break-glass made while running (BK-N242).
func (d *daemon) thawIfRequested(now time.Time) {
	if !statefile.Exists(d.state(thawRequest)) {
		return
	}
	d.record(d.ctl.LocalThaw(), now)
	if statefile.Remove(d.state(thawRequest)) != nil {
		d.errors++
	}
	d.persist()
}

// heal runs one healing cycle while frozen and alarms on the quarantine
// quota (ST-338): moving never fills the disk, but many moves are a flood.
func (d *daemon) heal(now time.Time) {
	d.thawIfRequested(now)
	if r := d.ctl.Tick(now); r != nil {
		d.record(*r, now)
		d.persist()
	}
	quota := d.cfg.QuotaFiles
	if quota <= 0 {
		quota = defaultQuota
	}
	if q := d.ctl.State().Quarantined; q-d.lastAlarm >= quota {
		d.lastAlarm = q
		d.record(heal.Report{Event: heal.EventQuota, Result: heal.ResultOK, Frozen: d.ctl.State().Frozen, Reason: strconv.FormatInt(q, 10)}, now)
	}
}

// poll pulls commands and ships the audit; a lost control plane keeps the
// freeze (BK-N242).
func (d *daemon) poll(now time.Time) {
	d.thawIfRequested(now)
	u := d.cfg.Collector.CommandsURL
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	body, err := d.client.Get(u + sep + "host=" + url.QueryEscape(d.cfg.Host) + "&after=" + strconv.FormatUint(d.ctl.State().LastSeq, 10))
	if err != nil {
		d.errors++
	} else if len(body) > 0 {
		var cmds []json.RawMessage
		if json.Unmarshal(body, &cmds) != nil {
			d.errors++
		}
		if len(cmds) > maxCommands {
			cmds = cmds[:maxCommands]
		}
		for _, w := range cmds {
			r, _ := d.ctl.Handle(w, now)
			d.record(r, now)
			d.persist()
		}
	}
	if now.Sub(d.lastBeat) >= heartbeatGap {
		d.lastBeat = now
		st := d.ctl.State()
		d.seal(envelope.KindHeartbeat, map[string]interface{}{
			"version": version, "component": "possessio-heal", "os": runtime.GOOS, "arch": runtime.GOARCH,
			"last_seq": st.LastSeq, "list_sha256": st.ListSHA256, "frozen": st.Frozen, "frozen_at": st.FrozenAt,
			"frozen_list": st.FrozenList, "quarantined": st.Quarantined, "restored": st.Restored,
			"errors": d.errors, "dropped": d.spool.Dropped(), "pending": d.spool.Len(),
		}, now)
	}
	if _, err := transport.Flush(d.spool, d.client); err != nil {
		d.errors++
	}
}

// runThaw is the local break-glass: root ends the freeze without the control
// plane; a running daemon applies it at its next cycle, and it is reported.
func runThaw(cfgPath string, stdout, stderr io.Writer) (code int) {
	cout, cerr := cli.New(stdout), cli.New(stderr)
	defer func() { code = cli.Exit(code, cout, cerr) }() // saída que falhou não passa por lida
	c, err := readConfig(cfgPath)
	if err != nil {
		cerr.Println(err)
		return 1
	}
	dir, err := absClean(c.StateDir, "state_dir")
	if err != nil {
		cerr.Println(err)
		return 1
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		cerr.Println(err)
		return 1
	}
	if err := statefile.Write(filepath.Join(dir, thawRequest), []byte("1")); err != nil {
		cerr.Println(err)
		return 1
	}
	cout.Println("thaw requested; the daemon ends the freeze within one cycle and reports it")
	return 0
}

// manifest builds a good list from the disk: what the delivery pipeline or
// an operator signs as a release notice (BK-N222). Files are hashed up to
// 1 GiB; above the good copy limit they are checked by hash only (BK-N224).
func manifest(roots []string, secret map[string]bool, source string) ([]byte, error) {
	l := heal.List{V: 1, Source: source}
	sort.Strings(roots)
	for _, r := range roots {
		if err := heal.CheckRoot(r); err != nil {
			return nil, err
		}
		res, err := fim.Scan(r, fim.Options{MaxFileSize: 1 << 30})
		if err != nil {
			return nil, err
		}
		es, err := heal.FromScan(res, func(p string) bool { return secret[r+"/"+p] })
		if err != nil {
			return nil, err
		}
		l.Roots = append(l.Roots, heal.RootList{Root: r, Entries: es})
	}
	b, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	if _, err := heal.ParseList(b); err != nil {
		return nil, err
	}
	return b, nil
}

func readJSON(path string, v interface{}) error { return statefile.ReadJSON(path, v) }

func writeJSON(path string, v interface{}) error { return statefile.WriteJSON(path, v) }

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

const usage = `usage: possessio-heal <command>
  version                          print version and platform
  keygen --out FILE                create an Ed25519 key (heal or operator)
  manifest --root DIR [--root DIR] [--secret PATH] --source pipeline|operator --out FILE
                                   write the good list of the roots and print its sha256
  sign --key F --key-id ID --host H --seq N --action release|simulate|freeze|thaw
       [--list-sha256 H] [--source S] [--reason R] [--posture paranoia] [--plan-hash H]
       [--accept ROOT:PATH:SHA256] [--ttl 10m]
                                   print a signed command (stand-in for the panel)
  add-signature --key F --key-id ID --in FILE
                                   add a second operator's signature
  run --config FILE [--once]       run the healer
  thaw --config FILE               end a freeze now, without the control plane
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) (code int) {
	cout, cerr := cli.New(stdout), cli.New(stderr)
	defer func() { code = cli.Exit(code, cout, cerr) }() // saída que falhou não passa por lida
	if len(args) == 0 {
		cerr.Print(usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch args[0] {
	case "version":
		cout.Printf("possessio-heal %s os=%s arch=%s go=%s\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return 0
	case "keygen":
		out := fs.String("out", "", "key file")
		if fs.Parse(args[1:]) != nil || *out == "" {
			return 2
		}
		pub, err := agent.Keygen(*out)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		cout.Printf("public key: %s\n", base64.StdEncoding.EncodeToString(pub))
		return 0
	case "manifest":
		var roots, secrets multi
		fs.Var(&roots, "root", "web root (repeatable)")
		fs.Var(&secrets, "secret", "absolute path excluded from the good copy (repeatable)")
		source := fs.String("source", "", "pipeline or operator")
		out := fs.String("out", "", "list file")
		if fs.Parse(args[1:]) != nil || len(roots) == 0 || *out == "" || (*source != "pipeline" && *source != "operator") {
			cerr.Print(usage)
			return 2
		}
		sec := map[string]bool{}
		for _, s := range secrets {
			sec[filepath.Clean(s)] = true
		}
		b, err := manifest(roots, sec, *source)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		if err := statefile.Write(*out, b); err != nil {
			cerr.Println(err)
			return 1
		}
		cout.Println(heal.Hash(b))
		return 0
	case "sign":
		key := fs.String("key", "", "operator key")
		kid := fs.String("key-id", "", "operator id in the heal configuration")
		host := fs.String("host", "", "target host id")
		seq := fs.Uint64("seq", 0, "sequence, greater than the last executed")
		action := fs.String("action", "", "release, simulate, freeze or thaw")
		list := fs.String("list-sha256", "", "good list (release, simulate, freeze)")
		source := fs.String("source", "", "pipeline or operator (release)")
		reason := fs.String("reason", "", "why (required for release)")
		posture := fs.String("posture", "", "the application's posture (paranoia for simulate and freeze)")
		plan := fs.String("plan-hash", "", "plan hash of the simulation (freeze)")
		var accepts multi
		fs.Var(&accepts, "accept", "ROOT:PATH:SHA256 accepted as legitimate for this freeze (repeatable)")
		ttl := fs.Duration("ttl", 10*time.Minute, "validity, at most 15m")
		if fs.Parse(args[1:]) != nil || *key == "" || *kid == "" || *host == "" || *seq == 0 || *action == "" {
			cerr.Print(usage)
			return 2
		}
		priv, err := agent.LoadKey(*key)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			cerr.Println(err)
			return 1
		}
		now := time.Now().UTC()
		c := heal.Command{V: 1, Cap: heal.Capability, ID: hex.EncodeToString(id), Host: *host, Seq: *seq,
			IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(*ttl).Format(time.RFC3339), Action: *action,
			Posture: *posture, ListSHA256: *list, Source: *source, Reason: *reason, PlanHash: *plan}
		for _, a := range accepts {
			i, j := strings.Index(a, ":"), strings.LastIndex(a, ":")
			if i <= 0 || j <= i {
				cerr.Println("accept: ROOT:PATH:SHA256")
				return 2
			}
			c.Accept = append(c.Accept, heal.Accepted{Root: a[:i], Path: a[i+1 : j], SHA256: a[j+1:]})
		}
		body, err := json.Marshal(c)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		w, err := signed.Sign(body, *kid, priv)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		cout.Println(string(w))
		return 0
	case "add-signature":
		key := fs.String("key", "", "operator key")
		kid := fs.String("key-id", "", "operator id")
		in := fs.String("in", "", "signed command file")
		if fs.Parse(args[1:]) != nil || *key == "" || *kid == "" || *in == "" {
			return 2
		}
		priv, err := agent.LoadKey(*key)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		b, err := statefile.ReadCapped(*in, signed.MaxWire) // comando a assinar, passado pelo operador
		if err != nil {
			cerr.Println(err)
			return 1
		}
		w, err := signed.AddSignature([]byte(strings.TrimSpace(string(b))), *kid, priv)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		cout.Println(string(w))
		return 0
	case "thaw":
		cfg := fs.String("config", "", "configuration file")
		if fs.Parse(args[1:]) != nil || *cfg == "" {
			return 2
		}
		return runThaw(*cfg, stdout, stderr)
	case "run":
		cfg := fs.String("config", "", "configuration file")
		once := fs.Bool("once", false, "one cycle and exit")
		if fs.Parse(args[1:]) != nil || *cfg == "" {
			return 2
		}
		d, err := newDaemonFromFile(*cfg)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		now := time.Now()
		d.record(heal.Report{Event: heal.EventStart, Result: heal.ResultOK, Frozen: d.ctl.State().Frozen, ListSHA256: d.ctl.State().ListSHA256}, now)
		d.poll(now)
		d.heal(now)
		if *once {
			return 0
		}
		poll, cycle := defaultPoll, defaultCycle
		if d.cfg.PollSeconds >= 10 {
			poll = time.Duration(d.cfg.PollSeconds) * time.Second
		}
		if d.cfg.CycleSeconds > 0 {
			cycle = time.Duration(d.cfg.CycleSeconds) * time.Second
		}
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
		pt, ct := time.NewTicker(poll), time.NewTicker(cycle)
		defer pt.Stop()
		defer ct.Stop()
		for {
			select {
			case <-stop:
				return 0 // a freeze outlives a restart by design (BK-N242)
			case <-pt.C:
				d.poll(time.Now())
			case <-ct.C:
				d.heal(time.Now())
			}
		}
	}
	cerr.Print(usage)
	return 2
}
