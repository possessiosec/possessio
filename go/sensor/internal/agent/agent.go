// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package agent runs the sensor cycle: heartbeat, scan, logs, ship. Every
// failure is local and counted; nothing here can block the host (BK-N23).
package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"possessio/sensor/internal/analysis"
	"possessio/sensor/internal/budget"
	"possessio/sensor/internal/bypass"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/fim"
	"possessio/sensor/internal/flows"
	"possessio/sensor/internal/netconn"
	"possessio/sensor/internal/osupdates"
	"possessio/sensor/internal/outbound"
	"possessio/sensor/internal/redact"
	"possessio/sensor/internal/sockowner"
	"possessio/sensor/internal/spool"
	"possessio/sensor/internal/strictjson"
	"possessio/sensor/internal/tail"
	"possessio/sensor/internal/transport"
	"possessio/sensor/internal/webcode"
)

// Defaults of BK-N22 and BK-N40, BK-N64.
const (
	DefaultReadBytesPerSecond = 4 << 20
	DefaultScanInterval       = time.Hour
	DefaultHeartbeat          = 60 * time.Second
	MaxUpload                 = 1 << 20
	pageEntries               = 2000
	pageLines                 = 500
)

// Collector settings.
type Collector struct {
	URL        string `json:"url"`
	PinSHA256  string `json:"pin_sha256"`
	ClientCert string `json:"client_cert"`
	ClientKey  string `json:"client_key"`
	// Renew: the client certificate came from enrollment with the collector's minimal CA; renew it before it
	// expires (BK-AE09). Off for certificates of the infrastructure CA, which the operator renews.
	Renew bool `json:"renew,omitempty"`
}

// Root to monitor.
type Root struct {
	Path              string `json:"path"`
	DocRoot           bool   `json:"docroot,omitempty"`
	UploadExecutables bool   `json:"upload_executables,omitempty"`
}

// Config is the local file owned by an administrator (BK-N25).
type Config struct {
	SensorID            string        `json:"sensor_id"`
	StateDir            string        `json:"state_dir"`
	KeyFile             string        `json:"key_file"`
	Collector           Collector     `json:"collector"`
	Roots               []Root        `json:"roots"`
	Logs                []string      `json:"logs"`
	ScanIntervalSeconds int           `json:"scan_interval_seconds,omitempty"`
	HeartbeatSeconds    int           `json:"heartbeat_seconds,omitempty"`
	ReadBytesPerSecond  int64         `json:"read_bytes_per_second,omitempty"`
	MaxFileSize         int64         `json:"max_file_size,omitempty"`
	SpoolBytes          int64         `json:"spool_bytes,omitempty"`
	AllowHigherBudget   bool          `json:"allow_higher_budget,omitempty"`
	CodeAnalysis        string        `json:"code_analysis,omitempty"` // "host" (B, default) or "collector" (A)
	Bypass              *BypassConfig `json:"bypass,omitempty"`
	// Flows: aggregated connections for the console's map, sent with each scan; on unless false.
	Flows *bool `json:"flows,omitempty"`
	// Egress turns on learning of outbound destinations (host-containment.md, BK-N200..N205); off when absent.
	Egress *EgressConfig `json:"egress,omitempty"`
}

// EgressConfig turns on learning: the sensor samples the connections the host opens and proposes the learned set; it enforces
// nothing. FirewallLogs lists which of Logs carry the fence's rate-limited lines (BK-N217); empty means all.
type EgressConfig struct {
	Learn         bool     `json:"learn"`
	AlarmOpenDays int      `json:"alarm_open_days,omitempty"`
	FirewallLogs  []string `json:"firewall_logs,omitempty"`
}

// BypassConfig turns on gate bypass detection (BK-N100). AccessLogs lists
// which of Logs are access logs of the application; empty means all.
type BypassConfig struct {
	Ports         []uint16 `json:"ports"`
	GateSources   []string `json:"gate_sources"`
	Monitors      []string `json:"monitors,omitempty"`
	AllowLoopback bool     `json:"allow_loopback,omitempty"`
	AccessLogs    []string `json:"access_logs,omitempty"`
}

// EventBypassDetected carries the addresses that reached the application
// without the gate in one cycle (BK-N103).
const EventBypassDetected = "bypass_detected"

const bypassPage = 100

func (c *Config) validate() error {
	switch {
	case c.SensorID == "":
		return errors.New("config: sensor_id is required")
	case c.StateDir == "" || c.KeyFile == "":
		return errors.New("config: state_dir and key_file are required")
	case c.Collector.URL == "" || c.Collector.ClientCert == "" || c.Collector.ClientKey == "":
		return errors.New("config: collector url, client_cert and client_key are required")
	}
	if c.CodeAnalysis != "" && c.CodeAnalysis != analysis.ModeHost && c.CodeAnalysis != analysis.ModeCollector {
		return errors.New("config: code_analysis must be host or collector")
	}
	if b, err := hex.DecodeString(c.Collector.PinSHA256); err != nil || len(b) != 32 {
		return errors.New("config: collector pin_sha256 must be 64 hex characters")
	}
	over := c.ReadBytesPerSecond > DefaultReadBytesPerSecond || c.MaxFileSize > fim.DefaultMaxFileSize || c.SpoolBytes > spool.DefaultCap
	if over && !c.AllowHigherBudget {
		return errors.New("config: a budget above the default needs allow_higher_budget (BK-N22)")
	}
	if c.ReadBytesPerSecond <= 0 {
		c.ReadBytesPerSecond = DefaultReadBytesPerSecond
	}
	return nil
}

// Agent is one sensor process.
type Agent struct {
	cfg        Config
	version    string
	tier       string
	configSHA  string
	binSHA     string
	sealer     *envelope.Sealer
	spool      *spool.Spool
	client     *transport.Client
	limiter    *budget.Limiter
	tailers    map[string]*tail.Tailer
	last       map[string]fim.Result
	lastScan   time.Time
	errors     int64
	analysis   *analysis.Controller
	deferred   []deferredFile
	bypass     *bypass.Detector
	accessLog  map[string]bool
	conns      func() ([]netconn.Conn, error)
	listen     func() (map[uint16]bool, error)
	flows      bool
	osChecked  time.Time // last os_updates report (BK-N270)
	cert       tls.Certificate
	certExpiry time.Time // client certificate NotAfter, for renewal (BK-AE09)
	renewTried time.Time
	learner    *outbound.Learner
	fwLogs     map[string]bool // nil: every log may carry the fence's lines
	blocked    outbound.BlockedLog
	proposed   time.Time
	owners     func(map[uint64]bool) map[uint64]string
}

// OSRoot is where the operating system is read for os_updates ("/" on a host; a directory in tests).
var OSRoot = "/"

// EventOSUpdates reports, read-only, whether the OS still gets fixes and what is pending (BK-N270..N276).
const EventOSUpdates = "os_updates"

// osUpdatesEvery: one report a day, and one at start.
const osUpdatesEvery = 24 * time.Hour

type deferredFile struct {
	root Root
	path string
}

// Load reads and validates the configuration and the local state.
func Load(path, version, tier string) (*Agent, error) {
	raw, err := readCapped(path, 1<<20)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := strictjson.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("config: %v", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	key, err := loadKey(cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.Collector.ClientCert, cfg.Collector.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("config: client certificate: %v", err)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	sp, err := spool.Open(filepath.Join(cfg.StateDir, "spool"), cfg.SpoolBytes)
	if err != nil {
		return nil, err
	}
	pin, _ := hex.DecodeString(cfg.Collector.PinSHA256)
	sum := sha256.Sum256(raw)
	a := &Agent{
		cfg: cfg, version: version, tier: tier, configSHA: hex.EncodeToString(sum[:]),
		spool: sp, client: transport.New(cfg.Collector.URL, cert, pin), cert: cert, certExpiry: certExpiry(cert),
		limiter: budget.NewLimiter(cfg.ReadBytesPerSecond, nil),
		tailers: map[string]*tail.Tailer{}, last: map[string]fim.Result{},
	}
	a.binSHA = a.hashSelf()
	a.flows = cfg.Flows == nil || *cfg.Flows
	a.conns, a.listen = netconn.Established, netconn.Listening
	if b := cfg.Bypass; b != nil {
		pol, err := bypass.NewPolicy(b.Ports, b.GateSources, b.Monitors, b.AllowLoopback)
		if err != nil {
			return nil, fmt.Errorf("config: bypass: %v", err)
		}
		if len(b.GateSources) == 0 {
			return nil, errors.New("config: bypass: gate_sources is required")
		}
		a.bypass = bypass.New(pol)
		a.conns = netconn.Established
		a.accessLog = map[string]bool{}
		for _, l := range b.AccessLogs {
			a.accessLog[l] = true
		}
	}
	if eg := cfg.Egress; eg != nil && eg.Learn {
		if eg.AlarmOpenDays < 0 || eg.AlarmOpenDays > 30 {
			return nil, errors.New("config: egress: alarm_open_days must be between 1 and 30")
		}
		var st outbound.State
		_ = readJSON(a.state("egress.json"), &st) // ausente na primeira execução: aprendizado começa agora
		a.learner = outbound.NewLearner(st, nil, readResolvers())
		a.owners = func(want map[uint64]bool) map[uint64]string { return sockowner.Lookup("/proc", want) }
		if len(eg.FirewallLogs) > 0 {
			a.fwLogs = map[string]bool{}
			for _, l := range eg.FirewallLogs {
				a.fwLogs[l] = true
			}
		}
	}
	var prevMode analysis.State
	_ = readJSON(a.state("analysis.json"), &prevMode) // ausente na primeira execução: começa do zero
	a.analysis = analysis.New(prevMode, analysis.Params{Version: version, ConfigSHA: a.configSHA, Tier: tier, Configured: cfg.CodeAnalysis})
	var ch struct {
		Seq  uint64 `json:"seq"`
		Prev string `json:"prev"`
	}
	if readJSON(a.state("chain.json"), &ch) == nil && ch.Seq > 0 {
		a.sealer = envelope.NewSealer(cfg.SensorID, key, ch.Seq, ch.Prev)
	} else {
		a.sealer = envelope.NewSealer(cfg.SensorID, key, 0, "")
		a.sealer.Restart = true // BK-N65
	}
	var ts map[string]tail.State
	_ = readJSON(a.state("tail.json"), &ts) // ausente: cada log começa do fim (BK-N31)
	for _, p := range cfg.Logs {
		st, known := ts[p]
		a.tailers[p] = tail.New(p, st)
		if !known { // o passado do log não é deste sensor: nem sai nem vira alerta
			if err := a.tailers[p].SkipToEnd(); err != nil {
				return nil, fmt.Errorf("start at the end of %s: %w", p, err)
			}
		}
	}
	for _, r := range cfg.Roots {
		var res fim.Result
		if readJSON(a.scanFile(r.Path), &res) == nil {
			a.last[r.Path] = res
		}
	}
	return a, nil
}

func (a *Agent) state(name string) string { return filepath.Join(a.cfg.StateDir, name) }

func (a *Agent) scanFile(root string) string {
	h := sha256.Sum256([]byte(root))
	return a.state("scan-" + hex.EncodeToString(h[:8]) + ".json")
}

// Interval of scans and heartbeats.
func (a *Agent) Interval() (scan, heartbeat time.Duration) {
	scan, heartbeat = DefaultScanInterval, DefaultHeartbeat
	if a.cfg.ScanIntervalSeconds > 0 {
		scan = time.Duration(a.cfg.ScanIntervalSeconds) * time.Second
	}
	if a.cfg.HeartbeatSeconds > 0 {
		heartbeat = time.Duration(a.cfg.HeartbeatSeconds) * time.Second
	}
	return
}

// Pending is the number of envelopes waiting in the spool.
func (a *Agent) Pending() int { return a.spool.Len() }

// Once runs a full cycle including a scan.
func (a *Agent) Once(now time.Time) error { return a.Cycle(now, true) }

// Cycle sends a heartbeat, scans when asked, reads logs and ships.
func (a *Agent) Cycle(now time.Time, scan bool) error {
	a.heartbeat(now)
	a.recordAnalysis(now)
	if scan {
		a.analysis.BeginCycle()
		a.evaluateDeferred(now)
		for _, r := range a.cfg.Roots {
			a.scanRoot(r, now)
		}
		a.lastScan = now
		a.recordAnalysis(now)
		a.checkFlows(now)
	}
	a.readLogs(now)
	a.checkBypass(now)
	a.checkEgress(now)
	a.checkOSUpdates(now)
	a.maybeRenew(now)
	if _, err := transport.Flush(a.spool, a.client); err != nil {
		a.errors++
	}
	return nil
}

// ScanDue says whether the periodic scan is due.
func (a *Agent) ScanDue(now time.Time) bool {
	s, _ := a.Interval()
	return a.lastScan.IsZero() || now.Sub(a.lastScan) >= s
}

// HeartbeatPayload of BK-N64.
type HeartbeatPayload struct {
	Version    string `json:"version"`
	Tier       string `json:"tier"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	BinarySHA  string `json:"binary_sha256"`
	ConfigSHA  string `json:"config_sha256"`
	Dropped    int64  `json:"dropped"`
	Rejected   int64  `json:"rejected"`
	Pending    int    `json:"pending"`
	Unreadable int    `json:"unreadable"`
	Errors     int64  `json:"errors"`

	AnalysisMode   string `json:"analysis_mode"`
	AnalysisReason string `json:"analysis_reason,omitempty"`
}

func (a *Agent) heartbeat(now time.Time) {
	unreadable := 0
	for _, r := range a.last {
		unreadable += r.Unreadable
	}
	a.seal(envelope.KindHeartbeat, HeartbeatPayload{
		Version: a.version, Tier: a.tier, OS: runtime.GOOS, Arch: runtime.GOARCH,
		BinarySHA: a.binSHA, ConfigSHA: a.configSHA,
		Dropped: a.spool.Dropped(), Rejected: a.client.Rejected(), Pending: a.spool.Len(),
		Unreadable: unreadable, Errors: a.errors,
		AnalysisMode: a.analysis.State().Mode, AnalysisReason: a.analysis.State().Reason,
	}, now)
}

// ScanPayload is one page of a scan.
type ScanPayload struct {
	Root       string          `json:"root"`
	Merkle     string          `json:"merkle"`
	Page       int             `json:"page"`
	Pages      int             `json:"pages"`
	Entries    []fim.Entry     `json:"entries"`
	Routes     []webcode.Route `json:"routes,omitempty"`
	Unreadable int             `json:"unreadable"`
	TooLarge   int             `json:"too_large"`
}

// DiffPayload of BK-N43.
type DiffPayload struct {
	Root    string       `json:"root"`
	Changes []fim.Change `json:"changes"`
}

// Events about analysis (BK-N55, BK-N57).
const (
	EventAnalysisModeChange = "analysis_mode_change"
	EventEvaluated          = "web_executable_evaluated"
)

// EventPayload of BK-N50, BK-N52, BK-N54 and BK-N57. In mode B the host
// fills Indicators; in mode A the collector does, from Content when uploaded.
type EventPayload struct {
	Event        string   `json:"event"`
	Root         string   `json:"root,omitempty"`
	Path         string   `json:"path,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	SHA256       string   `json:"sha256,omitempty"`
	Content      []byte   `json:"content,omitempty"`
	Indicators   []string `json:"indicators,omitempty"`
	NotEvaluated string   `json:"not_evaluated,omitempty"`
	From         string   `json:"from,omitempty"`
	To           string   `json:"to,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	Value        string   `json:"value,omitempty"`

	Bypass  []bypass.Finding   `json:"bypass,omitempty"`
	Egress  *outbound.Proposal `json:"egress,omitempty"`
	Blocked []outbound.Blocked `json:"blocked,omitempty"`
	Updates *osupdates.Report  `json:"updates,omitempty"`
	Dropped int                `json:"dropped,omitempty"`
	Flows   []flows.Flow       `json:"flows,omitempty"`
}

// EventFlows carries the aggregated connections of a scan (the console's map).
const EventFlows = "flows"

// maxFlows caps one flows event.
const maxFlows = 256

// checkFlows ships the established connections aggregated by direction, peer
// and service port. Read only (BK-N101); an unsupported platform sends nothing.
func (a *Agent) checkFlows(now time.Time) {
	if !a.flows || a.conns == nil {
		return
	}
	cs, err := a.conns()
	if errors.Is(err, netconn.ErrUnsupported) {
		return
	}
	if err != nil {
		a.errors++
		return
	}
	var listen map[uint16]bool
	if a.listen != nil {
		if l, lerr := a.listen(); lerr == nil {
			listen = l
		}
	}
	a.seal(envelope.KindEvent, EventPayload{Event: EventFlows, Flows: flows.Aggregate(cs, listen, maxFlows)}, now)
}

// checkOSUpdates ships the os_updates event at start and once a day. Only reads files; never runs the package
// manager nor refreshes its lists (BK-N271, S-0040 variant A: the legacy host is never changed).
func (a *Agent) checkOSUpdates(now time.Time) {
	if !a.osChecked.IsZero() && now.Sub(a.osChecked) < osUpdatesEvery {
		return
	}
	a.osChecked = now
	r := osupdates.Check(OSRoot, now)
	a.seal(envelope.KindEvent, EventPayload{Event: EventOSUpdates, Updates: &r}, now)
}

// checkBypass samples the established connections and ships the cycle's
// findings, at most 100 addresses per event (BK-N101, BK-N103). It never
// touches a connection (BK-N105).
func (a *Agent) checkBypass(now time.Time) {
	if a.bypass == nil {
		return
	}
	if cs, err := a.conns(); err != nil {
		a.errors++
	} else {
		a.bypass.CheckConns(cs, now)
	}
	dropped := a.bypass.Dropped
	a.bypass.Dropped = 0
	findings := a.bypass.Take()
	if len(findings) > 0 {
		a.alarm(now) // bypass_detected: not a clean period (BK-N204)
	}
	for i, page := range bypass.Pages(findings, bypassPage) {
		p := EventPayload{Event: EventBypassDetected, Bypass: page}
		if i == 0 {
			p.Dropped = dropped
		}
		a.seal(envelope.KindEvent, p, now)
	}
}

func (a *Agent) recordAnalysis(now time.Time) {
	for _, ch := range a.analysis.TakeChanges() {
		a.seal(envelope.KindEvent, EventPayload{Event: EventAnalysisModeChange, From: ch.From, To: ch.To, Reason: ch.Reason, Value: ch.Value}, now)
	}
	if err := writeJSON(a.state("analysis.json"), a.analysis.State()); err != nil {
		a.errors++
	}
}

// inspect reads one executable and evaluates it in mode B; content is kept
// for shipping only when the operator enabled uploads (BK-N52).
func (a *Agent) inspect(r Root, rel string, p *EventPayload) {
	var content []byte
	if a.analysis.Mode() == analysis.ModeHost || r.UploadExecutables {
		content = a.readUpload(filepath.Join(r.Path, filepath.FromSlash(rel)))
	}
	if content == nil && a.analysis.Mode() == analysis.ModeHost {
		p.NotEvaluated = analysis.NotEvaluatedTooLarge
	} else {
		res := a.analysis.Evaluate(content)
		p.Indicators, p.NotEvaluated = res.Indicators, res.NotEvaluated
		if res.NotEvaluated == analysis.NotEvaluatedDeferred {
			a.deferred = append(a.deferred, deferredFile{root: r, path: rel})
		}
	}
	if r.UploadExecutables {
		p.Content = content
	}
}

func (a *Agent) evaluateDeferred(now time.Time) {
	pending := a.deferred
	a.deferred = nil
	for _, d := range pending {
		p := EventPayload{Event: EventEvaluated, Root: d.root.Path, Path: d.path}
		a.inspect(d.root, d.path, &p)
		if p.NotEvaluated != analysis.NotEvaluatedDeferred {
			a.seal(envelope.KindEvent, p, now)
		}
	}
}

func (a *Agent) scanRoot(r Root, now time.Time) {
	res, err := fim.Scan(r.Path, fim.Options{MaxFileSize: a.cfg.MaxFileSize, Limiter: a.limiter})
	if err != nil {
		a.errors++
		return
	}
	pages := (len(res.Entries) + pageEntries - 1) / pageEntries
	if pages == 0 {
		pages = 1
	}
	for i := 0; i < pages; i++ {
		lo, hi := i*pageEntries, (i+1)*pageEntries
		if hi > len(res.Entries) {
			hi = len(res.Entries)
		}
		p := ScanPayload{Root: r.Path, Merkle: res.Root, Page: i + 1, Pages: pages, Entries: res.Entries[lo:hi], Unreadable: res.Unreadable, TooLarge: res.TooLarge}
		if r.DocRoot {
			p.Routes = webcode.Routes(fim.Result{Entries: p.Entries})
		}
		a.seal(envelope.KindScan, p, now)
	}
	if prev, ok := a.last[r.Path]; ok {
		changes := fim.Diff(prev, res)
		for lo := 0; lo < len(changes); lo += pageEntries {
			hi := lo + pageEntries
			if hi > len(changes) {
				hi = len(changes)
			}
			a.seal(envelope.KindDiff, DiffPayload{Root: r.Path, Changes: changes[lo:hi]}, now)
		}
		if r.DocRoot {
			byPath := map[string]fim.Entry{}
			for _, e := range res.Entries {
				byPath[e.Path] = e
			}
			for _, ev := range webcode.ExecutableChanges(changes) {
				p := EventPayload{Event: ev.Event, Root: r.Path, Path: ev.Path, Kind: ev.Kind, SHA256: byPath[ev.Path].SHA256}
				if byPath[ev.Path].Type == fim.TypeFile {
					a.inspect(r, ev.Path, &p)
				}
				a.seal(envelope.KindEvent, p, now)
				a.alarm(now) // an executable change in the web root: not a clean period (BK-N204)
			}
		}
	}
	a.last[r.Path] = res
	if err := writeJSON(a.scanFile(r.Path), res); err != nil {
		a.errors++
	}
}

func (a *Agent) readUpload(p string) []byte {
	info, err := os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(filepath.Clean(p)) // upload listado pela configuração do operador, conferido por Lstat acima
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }() // só leitura
	b, err := io.ReadAll(io.LimitReader(a.limiter.Reader(f), MaxUpload+1))
	if err != nil || len(b) > MaxUpload {
		return nil
	}
	return b
}

// LogPayload of BK-N31..N33.
type LogPayload struct {
	File   string      `json:"file"`
	Lines  []tail.Line `json:"lines"`
	Events []string    `json:"events,omitempty"`
}

func (a *Agent) readLogs(now time.Time) {
	states := map[string]tail.State{}
	for _, p := range a.cfg.Logs {
		t := a.tailers[p]
		lines, events, err := t.Poll()
		if err != nil {
			a.errors++
		}
		for i := range lines {
			if a.bypass != nil && (len(a.accessLog) == 0 || a.accessLog[p]) {
				a.bypass.CheckLogLine(p, lines[i].Text, now)
			}
			if a.learner != nil && (a.fwLogs == nil || a.fwLogs[p]) {
				a.blocked.Add(lines[i].Text, now)
			}
			lines[i].Text = redact.Line(lines[i].Text)
		}
		for lo := 0; lo < len(lines) || (lo == 0 && len(events) > 0); lo += pageLines {
			hi := lo + pageLines
			if hi > len(lines) {
				hi = len(lines)
			}
			lp := LogPayload{File: p, Lines: lines[lo:hi]}
			if lo == 0 {
				lp.Events = events
			}
			a.seal(envelope.KindLog, lp, now)
			if hi == len(lines) {
				break
			}
		}
		states[p] = t.State()
	}
	if err := writeJSON(a.state("tail.json"), states); err != nil {
		a.errors++
	}
}

func (a *Agent) seal(kind string, payload interface{}, now time.Time) {
	w, err := a.sealer.Seal(kind, payload, now)
	if err != nil {
		a.errors++
		return
	}
	if err := a.spool.Put(w); err != nil {
		a.errors++
	}
	seq, prev := a.sealer.Position()
	if err := writeJSON(a.state("chain.json"), map[string]interface{}{"seq": seq, "prev": prev}); err != nil {
		a.errors++
	}
}

func (a *Agent) hashSelf() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(filepath.Clean(exe)) // o próprio executável
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }() // só leitura
	h := sha256.New()
	// Leitura parcial daria um hash que não é o do binário: melhor nenhum hash que um falso.
	if _, err := io.Copy(h, a.limiter.Reader(f)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Keygen creates the sensor key (BK-N61); it never overwrites one.
func Keygen(path string) (ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // keygen --out do operador; O_EXCL nunca sobrescreve
	if err != nil {
		return nil, err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		_ = f.Close()
		return nil, err
	}
	// Chave que não chegou ao disco não pode ser dada como criada.
	if err := f.Close(); err != nil {
		return nil, err
	}
	return pub, nil
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	b, err := readCapped(path, 16<<10)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("key: not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("key: not Ed25519")
	}
	return ek, nil
}

func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) // chave e certificado da configuração do operador
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // só leitura
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return b, nil
}

func readJSON(path string, v interface{}) error {
	b, err := os.ReadFile(filepath.Clean(path)) // só arquivos do diretório de estado (a.state)
	if err != nil {
		return err
	}
	return strictjson.Lenient(b, v)
}

// writeJSON writes atomically inside the state directory only.
func writeJSON(path string, v interface{}) error {
	b, err := strictjson.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		_ = os.Remove(tmp) // limpeza; o erro que importa é o da escrita
		return err
	}
	return os.Rename(tmp, path)
}

// LoadKey reads an Ed25519 private key written by Keygen.
func LoadKey(path string) (ed25519.PrivateKey, error) { return loadKey(path) }

// Events of the egress learning (host-containment.md §3, BK-N217).
const (
	EventEgressLearned = "egress_learned"
	EventEgressBlocked = "egress_blocked"
)

// ResolvConf is where the host's resolvers are read ("/etc/resolv.conf"; a file in tests).
var ResolvConf = "/etc/resolv.conf"

// egressEvery: the learned set is shipped at start and once a day.
const egressEvery = 24 * time.Hour

// maxProposed destinations per egress_learned event; more go in further events.
const maxProposed = 512

func readResolvers() []netip.Addr {
	f, err := os.Open(filepath.Clean(ResolvConf)) // resolv.conf do host, só leitura
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }() // só leitura
	return outbound.Resolvers(f)
}

// alarm marks the period as not clean for learning (BK-N204).
func (a *Agent) alarm(now time.Time) {
	if a.learner == nil {
		return
	}
	days := 0
	if a.cfg.Egress != nil {
		days = a.cfg.Egress.AlarmOpenDays
	}
	a.learner.Alarm(now, time.Duration(days)*24*time.Hour)
}

// checkEgress samples the connections the host opened, ships the fence's
// blocked attempts read from the logs, and the learned set once a day. It
// only reads (BK-N101); the owner of a socket is known only for processes
// of the sensor's own account, the rest stays unknown (BK-N200).
func (a *Agent) checkEgress(now time.Time) {
	if a.learner == nil {
		return
	}
	if bl := a.blocked.Take(); len(bl) > 0 || a.blocked.Dropped > 0 {
		a.seal(envelope.KindEvent, EventPayload{Event: EventEgressBlocked, Blocked: bl, Dropped: a.blocked.Dropped}, now)
		a.blocked.Dropped = 0
	}
	cs, err := a.conns()
	if errors.Is(err, netconn.ErrUnsupported) {
		return
	}
	if err != nil {
		a.errors++
		return
	}
	var listen map[uint16]bool
	if a.listen != nil {
		if l, lerr := a.listen(); lerr == nil {
			listen = l
		}
	}
	want := map[uint64]bool{}
	for _, c := range cs {
		if c.Inode != 0 && listen != nil && !listen[c.Local.Port()] {
			want[c.Inode] = true
		}
	}
	var owners map[uint64]string
	if a.owners != nil && len(want) > 0 {
		owners = a.owners(want)
	}
	a.learner.Observe(outbound.FromConns(cs, listen, owners), now)
	if a.learner.Changed() {
		if err := writeJSON(a.state("egress.json"), a.learner.State()); err != nil {
			a.errors++
		}
	}
	if !a.proposed.IsZero() && now.Sub(a.proposed) < egressEvery {
		return
	}
	a.proposed = now
	p := a.learner.Proposal(now)
	all, review := p.Dests, p.Review
	for i := 0; i == 0 || i < len(all); i += maxProposed {
		page := p
		hi := i + maxProposed
		if hi > len(all) {
			hi = len(all)
		}
		page.Dests = all[i:hi]
		if i > 0 {
			page.Review = nil
		} else if len(review) > maxProposed {
			page.Review = review[:maxProposed]
		}
		a.seal(envelope.KindEvent, EventPayload{Event: EventEgressLearned, Egress: &page}, now)
	}
}
