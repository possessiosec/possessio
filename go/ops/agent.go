// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ops

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/ops/alert"
	"possessiosec.com/possessio/go/ops/capacity"
	"possessiosec.com/possessio/go/ops/quota"
	"possessiosec.com/possessio/go/ops/rollout"
)

// StatusFile is the name of the status the console reads.
const StatusFile = "ops-status.json"

// Machine is the host right now.
type Machine struct {
	CPUs         int     `json:"cpus"`
	Load1        float64 `json:"load1"` // -1 unknown
	Mem          int64   `json:"mem_bytes"`
	MemAvailable int64   `json:"mem_available_bytes"`
	DiskTotal    int64   `json:"disk_total_bytes"`
	DiskFree     int64   `json:"disk_free_bytes"`
	Inodes       int64   `json:"inodes"`
	InodesFree   int64   `json:"inodes_free"`
}

// Latency is the user-facing latency: the stable side's application probes.
type Latency struct {
	P50       time.Duration `json:"p50_ns"`
	P99       time.Duration `json:"p99_ns"`
	Last      time.Duration `json:"last_ns"`
	ErrorRate float64       `json:"error_rate"`
	Samples   int           `json:"samples"`
}

// UpdateStatus is what the console shows about versions.
type UpdateStatus struct {
	Current      rollout.Release   `json:"current"`
	Previous     []rollout.Release `json:"previous"`
	Phase        string            `json:"phase"`
	Candidate    *rollout.Release  `json:"candidate,omitempty"`
	Percent      int               `json:"percent,omitempty"`
	ObserveUntil time.Time         `json:"observe_until,omitempty"`
	Bad          []rollout.Bad     `json:"bad"`
	Events       []rollout.Event   `json:"events"`
	NextCanary   *capacity.Report  `json:"next_canary,omitempty"` // whole-stack canary, checked every round
}

// MailStatus says whether alarms can leave the host.
type MailStatus struct {
	Configured bool      `json:"configured"`
	Mode       string    `json:"mode,omitempty"`
	LastSent   time.Time `json:"last_sent,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
}

// Status is ops-status.json. It carries sizes, dates, counts and versions;
// never request content, personal data or secrets.
type Status struct {
	At      time.Time        `json:"at"`
	Host    string           `json:"host"`
	Version string           `json:"version,omitempty"` // release running, with or without the update guard
	Health  string           `json:"health"`            // ok | warn | critical
	Machine Machine          `json:"machine"`
	Latency Latency          `json:"latency"`
	Probes  []rollout.Stats  `json:"probes"`
	Storage quota.Snapshot   `json:"storage"`
	Update  *UpdateStatus    `json:"update,omitempty"`
	Long    *LongevityStatus `json:"longevity,omitempty"`
	Alarms  []alert.Active   `json:"alarms"`
	Mail    MailStatus       `json:"mail"`
}

// Agent runs the rounds.
type Agent struct {
	cfg      *Config
	prof     capacity.Profile
	svcs     []capacity.Service
	quotas   *quota.Manager
	window   *rollout.Window
	prober   *rollout.Prober
	guard    *rollout.Guard
	notifier *alert.Notifier
	// StatusDir, when set, gets a second copy of the status, readable by the
	// group of the process: the console sees it and never the state directory,
	// which holds the audit key.
	StatusDir string

	mail     *alert.SMTPConfig
	sendMail func(context.Context, alert.Message) error
	trail    *audit.Trail
	interval time.Duration
	now      func() time.Time

	mu         sync.Mutex
	events     []rollout.Event
	mailSt     MailStatus
	lastReport string // date of the last daily report
	long       *longState
}

// New builds an agent from a validated config.
func New(cfg *Config) (*Agent, error) {
	a := &Agent{cfg: cfg, now: time.Now, window: rollout.NewWindow(15*time.Minute, 1000)}
	var err error
	if a.prof, a.svcs, err = cfg.Profile(); err != nil {
		return nil, err
	}
	a.interval, _ = dur(cfg.Interval, time.Minute)
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	m := &quota.Manager{Reserve: a.prof.DiskReserve, PauseFlag: cfg.PauseFlag, GiveOrder: a.prof.GiveOrder,
		Free: func() (int64, error) {
			h, err := capacity.Probe(cfg.DataDir)
			return h.DiskFree, err
		}}
	for _, q := range a.prof.Quotas {
		d, ok := cfg.Kinds[q.Kind]
		if !ok {
			continue // kind not stored on this host (for example postgres in an external database)
		}
		m.Kinds = append(m.Kinds, quota.Kind{Name: q.Kind, Dir: d.Dir, Pattern: d.Pattern, Quota: q.Bytes,
			MinRetention: time.Duration(q.MinRetentionDays) * quota.Day, WarnDays: d.WarnDays, MeasureOnly: cfg.MeasureOnly || a.prof.MeasureOnly[q.Kind]})
	}
	for k := range cfg.Kinds {
		if _, ok := a.prof.Quota(k); !ok {
			return nil, fmt.Errorf("ops: kinds.%s sem quota_%s no capacity.conf", k, k)
		}
	}
	a.quotas = m
	var ca []byte
	if cfg.ProbeCA != "" {
		if ca, err = os.ReadFile(cfg.ProbeCA); err != nil {
			return nil, err
		}
	}
	if a.prober, err = rollout.NewProber(ca, 5*time.Second); err != nil {
		return nil, err
	}
	if u := cfg.Update; u != nil {
		if err := os.MkdirAll(u.SwitchDir, 0o700); err != nil {
			return nil, err
		}
		stage, _ := dur(u.StageMin, 30*time.Minute)
		obs, _ := dur(u.Observe, 48*time.Hour)
		if a.guard, err = rollout.Open(u.Dir, rollout.Policy{StageMin: stage, Observe: obs, InPlace: u.Strategy == rollout.StrategyInPlace}, rollout.FileSwitcher{Dir: u.SwitchDir}, u.Current); err != nil {
			return nil, err
		}
	}
	if s := cfg.SMTP; s != nil {
		mc := s.SMTPConfig
		if s.PasswordFile != "" {
			b, err := os.ReadFile(s.PasswordFile)
			if err != nil {
				return nil, err
			}
			mc.Password = strings.TrimRight(string(b), "\r\n")
		}
		if s.CAFile != "" {
			pem, err := os.ReadFile(s.CAFile)
			if err != nil {
				return nil, err
			}
			mc.RootCAs = x509.NewCertPool()
			if !mc.RootCAs.AppendCertsFromPEM(pem) {
				return nil, errors.New("ops: smtp.ca_file sem certificado")
			}
		}
		a.mail = &mc
		a.sendMail = mc.Send
		a.mailSt = MailStatus{Configured: true, Mode: mc.Mode}
		a.notifier = &alert.Notifier{Host: cfg.HostName, Repeat: time.Duration(s.RepeatHours) * time.Hour, MaxPerHour: s.MaxPerHour}
	} else {
		a.notifier = &alert.Notifier{Host: cfg.HostName}
	}
	if a.trail, err = openTrail(cfg.StateDir); err != nil {
		return nil, err
	}
	if err := a.initLongevity(); err != nil {
		return nil, err
	}
	return a, nil
}

// Close ends the audit trail.
func (a *Agent) Close() error { return a.trail.Close() }

func openTrail(dir string) (*audit.Trail, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	var key ed25519.PrivateKey
	b, err := root.ReadFile("audit.key")
	switch {
	case err == nil:
		seed, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if derr != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("ops: audit.key ilegível")
		}
		key = ed25519.NewKeyFromSeed(seed)
	case errors.Is(err, fs.ErrNotExist):
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		f, err := root.OpenFile("audit.key", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		_, werr := f.WriteString(base64.StdEncoding.EncodeToString(seed) + "\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return nil, werr
		}
		key = ed25519.NewKeyFromSeed(seed)
	default:
		return nil, err
	}
	if err := root.Mkdir("audit", 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return audit.Open(filepath.Join(dir, "audit"), audit.Options{ID: "ops", Signer: audit.NewEd25519Signer("ops-audit", key),
		CheckpointEvery: 100, CheckpointInterval: time.Hour})
}

func (a *Agent) audit(typ string, fields ...audit.Field) {
	if _, err := a.trail.Append(typ, fields); err != nil {
		fmt.Fprintf(os.Stderr, "possessio-ops: auditoria: %v\n", err)
	}
}

// Run loops until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	t := time.NewTicker(a.interval)
	defer t.Stop()
	for {
		if _, err := a.Round(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "possessio-ops: %v\n", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Round is one pass. It always writes a status, even a partial one: the
// console must see that something is wrong rather than an old good status.
func (a *Agent) Round(ctx context.Context) (Status, error) {
	now := a.now().UTC()
	st := Status{At: now, Host: a.cfg.HostName, Version: releaseVersion(a.cfg.ReleaseEnv)}
	var errs []string

	host, err := capacity.Probe(a.cfg.DataDir)
	if err != nil {
		errs = append(errs, "sonda da máquina: "+err.Error())
	}
	st.Machine = Machine{CPUs: host.CPUs, Load1: load1(), Mem: host.Mem, MemAvailable: host.MemAvailable,
		DiskTotal: host.DiskTotal, DiskFree: host.DiskFree, Inodes: host.Inodes, InodesFree: host.InodesFree}

	// What is turned on may have changed since the last round (egress.sh on).
	if _, svcs, err := a.cfg.Profile(); err != nil {
		errs = append(errs, "perfil de capacidade: "+err.Error())
	} else {
		a.svcs = svcs
	}
	snap, qev, err := a.quotas.Enforce()
	if err != nil {
		errs = append(errs, err.Error())
	}
	st.Storage = snap
	for _, e := range qev {
		a.audit("ops.storage."+e.Type, audit.Field{K: "kind", V: e.Kind}, audit.Field{K: "file", V: e.File},
			audit.Field{K: "bytes", V: e.Bytes}, audit.Field{K: "detail", V: e.Detail})
	}

	for _, p := range a.cfg.Probes {
		a.window.Add(p, a.prober.Probe(ctx, p))
	}
	st.Probes = a.window.Stats()
	st.Latency = latencyOf(st.Probes)

	if a.guard != nil {
		st.Update = a.updateRound(ctx, st.Probes, host, snap)
	}

	long, lerrs := a.longevityRound(ctx, &st)
	st.Long = long
	errs = append(errs, lerrs...)

	alarms := a.alarms(st, errs)
	if msg := a.notifier.Update(now, alarms); msg != nil {
		a.send(ctx, *msg, "alarm")
	}
	st.Alarms = a.notifier.Active()
	st.Health = "ok"
	for _, al := range st.Alarms {
		if al.Severity == alert.Critical {
			st.Health = "critical"
			break
		}
		st.Health = "warn"
	}
	a.maybeReport(ctx, st)
	a.mu.Lock()
	st.Mail = a.mailSt
	a.mu.Unlock()
	if err := writeStatus(filepath.Join(a.cfg.StateDir, StatusFile), st, 0o600); err != nil {
		errs = append(errs, err.Error())
	}
	if a.StatusDir != "" {
		if err := writeStatus(filepath.Join(a.StatusDir, StatusFile), st, 0o640); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return st, errors.New(strings.Join(errs, "; "))
	}
	return st, nil
}

var versionRe = regexp.MustCompile(`(?m)^POSSESSIO_VERSION=([A-Za-z0-9._-]{1,64})\r?$`)

// releaseVersion reads the running version; anything unexpected is "".
func releaseVersion(path string) string {
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil || len(b) > 64<<10 {
		return ""
	}
	if m := versionRe.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

func latencyOf(stats []rollout.Stats) Latency {
	var l Latency
	for _, s := range stats {
		if s.Target.Role != rollout.RoleApp || s.Target.Side != rollout.SideStable {
			continue
		}
		if s.P99 > l.P99 {
			l.P99 = s.P99
		}
		if s.P50 > l.P50 {
			l.P50 = s.P50
		}
		if s.Last > l.Last {
			l.Last = s.Last
		}
		if s.ErrorRate > l.ErrorRate {
			l.ErrorRate = s.ErrorRate
		}
		l.Samples += s.Samples
	}
	return l
}

func (a *Agent) updateRound(ctx context.Context, stats []rollout.Stats, host capacity.Host, snap quota.Snapshot) *UpdateStatus {
	used := capacity.Usage{}
	for _, k := range snap.Kinds {
		used[k.Kind] = k.Bytes
	}
	check := func(services []string) (bool, string) {
		r := capacity.Canary(a.prof, a.svcs, services, host, used)
		if r.OK {
			return true, ""
		}
		var why []string
		for _, s := range r.Shortfalls {
			why = append(why, s.Message)
		}
		return false, strings.Join(why, "; ")
	}
	var evs []rollout.Event
	if offer, ok := a.takeOffer(); ok {
		evs = append(evs, a.guard.Offer(ctx, offer, check, stats)...)
	}
	evs = append(evs, a.guard.Tick(ctx, stats)...)
	for _, e := range evs {
		a.audit("ops.update."+e.Type, audit.Field{K: "version", V: e.Version}, audit.Field{K: "to", V: e.To},
			audit.Field{K: "percent", V: e.Percent}, audit.Field{K: "reason", V: e.Reason}, audit.Field{K: "evidence", V: e.Evidence})
	}
	a.mu.Lock()
	a.events = append(a.events, evs...)
	if len(a.events) > 20 {
		a.events = a.events[len(a.events)-20:]
	}
	events := append([]rollout.Event(nil), a.events...)
	a.mu.Unlock()
	if len(evs) > 0 {
		a.updateMail(ctx, evs)
	}
	s := a.guard.State()
	whole := capacity.Canary(a.prof, a.svcs, nil, host, used)
	us := &UpdateStatus{Current: s.Current, Previous: s.Previous, Phase: s.Phase, Candidate: s.Candidate,
		ObserveUntil: s.ObserveUntil, Bad: a.guard.BadList(), Events: events, NextCanary: &whole}
	if s.Phase == rollout.PhaseCanary {
		us.Percent = a.guard.Policy.Stages[s.Stage]
	}
	if us.Bad == nil {
		us.Bad = []rollout.Bad{}
	}
	return us
}

// takeOffer reads and removes update.dir/offer.json, written by the
// component that fetched and verified a release (signature, CI identity,
// digest). The guard re-checks version, digest shape and the bad list.
func (a *Agent) takeOffer() (rollout.Release, bool) {
	root, err := os.OpenRoot(a.cfg.Update.Dir)
	if err != nil {
		return rollout.Release{}, false
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat("offer.json")
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return rollout.Release{}, false
	}
	b, err := root.ReadFile("offer.json")
	_ = root.Remove("offer.json")
	if err != nil {
		return rollout.Release{}, false
	}
	var r rollout.Release
	if _, err := jsonstrict.ParseObject(string(b)); err != nil || json.Unmarshal(b, &r) != nil {
		a.audit("ops.update.offer_invalid")
		return rollout.Release{}, false
	}
	return r, true
}

// Rollbacks, bad versions and capacity deferrals go out at once, apart from
// the alarm digest, because someone has to look at them now (BK-OP36).
func (a *Agent) updateMail(ctx context.Context, evs []rollout.Event) {
	var b strings.Builder
	important := false
	for _, e := range evs {
		switch e.Type {
		case "rollback", "marked-bad", "rollback-impossible", "deferred", "refused":
			important = true
		}
		fmt.Fprintf(&b, "%s %s", e.Type, e.Version)
		if e.To != "" {
			fmt.Fprintf(&b, " -> %s", e.To)
		}
		if e.Reason != "" {
			fmt.Fprintf(&b, ": %s", e.Reason)
		}
		if e.Evidence != "" {
			fmt.Fprintf(&b, " (%s)", e.Evidence)
		}
		b.WriteString("\n")
	}
	if !important {
		return
	}
	b.WriteString("\nVersões marcadas como ruins nunca são reinstaladas. Detalhes na console, tela Atualizações.\n")
	if a.send(ctx, alert.Message{Subject: fmt.Sprintf("[Possessio %s] atualização: %s", a.cfg.HostName, evs[0].Type), Body: b.String()}, "update") {
		for _, e := range evs {
			if e.Type == "marked-bad" {
				_ = a.guard.MarkReported(e.Version)
			}
		}
	}
}

func (a *Agent) send(ctx context.Context, m alert.Message, what string) bool {
	if a.sendMail == nil {
		return false
	}
	err := a.sendMail(ctx, m)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.mailSt.LastError = err.Error()
		a.audit("ops.mail.failed", audit.Field{K: "what", V: what}, audit.Field{K: "error", V: err.Error()})
		return false
	}
	a.mailSt.LastSent, a.mailSt.LastError = a.now().UTC(), ""
	a.audit("ops.mail.sent", audit.Field{K: "what", V: what}, audit.Field{K: "subject", V: m.Subject})
	return true
}

func pct(part, total int64) float64 {
	if total <= 0 {
		return 100
	}
	return float64(part) * 100 / float64(total)
}

// alarms turns the status into this round's alarms (BK-OP25).
func (a *Agent) alarms(st Status, errs []string) []alert.Alarm {
	t := a.cfg.Thresholds.defaults()
	var out []alert.Alarm
	add := func(key, sev, title, detail string) {
		out = append(out, alert.Alarm{Key: key, Severity: sev, Title: title, Detail: detail})
	}
	m := st.Machine
	if m.DiskTotal > 0 {
		free := pct(m.DiskFree, m.DiskTotal)
		switch {
		case free < t.DiskFreeCritPct:
			add("disk.free", alert.Critical, "Disco quase cheio", fmt.Sprintf("%.1f%% livre (%s)", free, capacity.Human(m.DiskFree)))
		case free < t.DiskFreeWarnPct:
			add("disk.free", alert.Warn, "Pouco espaço em disco", fmt.Sprintf("%.1f%% livre (%s)", free, capacity.Human(m.DiskFree)))
		}
	}
	if m.Mem > 0 && m.MemAvailable > 0 {
		avail := pct(m.MemAvailable, m.Mem)
		switch {
		case avail < t.MemAvailCritPct:
			add("memory.available", alert.Critical, "Memória quase esgotada", fmt.Sprintf("%.1f%% disponível (%s)", avail, capacity.Human(m.MemAvailable)))
		case avail < t.MemAvailWarnPct:
			add("memory.available", alert.Warn, "Pouca memória disponível", fmt.Sprintf("%.1f%% disponível (%s)", avail, capacity.Human(m.MemAvailable)))
		}
	}
	if m.Load1 >= 0 && m.CPUs > 0 {
		per := m.Load1 / float64(m.CPUs)
		switch {
		case per >= t.LoadCritPerCore:
			add("cpu.load", alert.Critical, "CPU saturada", fmt.Sprintf("carga %.2f em %d núcleos", m.Load1, m.CPUs))
		case per >= t.LoadWarnPerCore:
			add("cpu.load", alert.Warn, "CPU alta", fmt.Sprintf("carga %.2f em %d núcleos", m.Load1, m.CPUs))
		}
	}
	if p99 := st.Latency.P99; st.Latency.Samples > 0 {
		switch {
		case p99 >= time.Duration(t.LatencyCritMs)*time.Millisecond:
			add("latency.p99", alert.Critical, "Latência muito alta", fmt.Sprintf("p99 %s nas aplicações protegidas", p99.Round(time.Millisecond)))
		case p99 >= time.Duration(t.LatencyWarnMs)*time.Millisecond:
			add("latency.p99", alert.Warn, "Latência alta", fmt.Sprintf("p99 %s nas aplicações protegidas", p99.Round(time.Millisecond)))
		}
	}
	for _, p := range st.Probes {
		switch {
		case p.ConsecutiveBad >= 3:
			add("probe."+p.Target.Name, alert.Critical, map[string]string{rollout.RoleApp: "Aplicação protegida fora do ar",
				rollout.RoleGate: "Gate sem responder", rollout.RoleEdge: "Borda sem responder"}[p.Target.Role],
				fmt.Sprintf("%s: %d sondas seguidas falharam", p.Target.Name, p.ConsecutiveBad))
		case p.Samples >= 10 && p.ErrorRate >= t.ProbeErrWarnRate:
			add("probe."+p.Target.Name, alert.Warn, "Erros nas sondas", fmt.Sprintf("%s: %.1f%% de falhas", p.Target.Name, p.ErrorRate*100))
		}
	}
	s := st.Storage
	if s.ReserveLow {
		add("storage.reserve", alert.Critical, "Reserva final do disco ameaçada", "os tipos descartáveis já cederam o que podiam")
	}
	if s.PcapPaused {
		add("storage.pcap", alert.Critical, "Captura de pacotes pausada", "falta espaço para manter a retenção mínima")
	}
	for _, k := range s.Kinds {
		switch {
		case k.LowRetention && k.MinRetentionDays > 0:
			add("storage."+k.Kind+".retention", alert.Critical, "Retenção mínima em risco: "+k.Kind,
				fmt.Sprintf("a cota guarda %.0f dias no ritmo atual; o mínimo é %d", k.CoverDays, k.MinRetentionDays))
		case k.LowRetention:
			add("storage."+k.Kind+".retention", alert.Warn, "Pouco tempo de registro: "+k.Kind,
				fmt.Sprintf("a cota guarda %.1f dias no ritmo atual; o mais antigo presente é de %s", k.CoverDays, k.Oldest.Format("2006-01-02")))
		}
		if k.OverQuota && k.MinRetentionDays > 0 {
			add("storage."+k.Kind+".quota", alert.Warn, "Cota excedida por retenção: "+k.Kind,
				fmt.Sprintf("%s de %s; nada é apagado antes de %d dias", capacity.Human(k.Bytes), capacity.Human(k.Quota), k.MinRetentionDays))
		}
	}
	if u := st.Update; u != nil {
		if u.Phase == rollout.PhaseHeld {
			add("update.held", alert.Critical, "Atualização retida", "a volta automática não completou; corrija e libere pela linha de comando")
		}
		if u.NextCanary != nil && !u.NextCanary.OK {
			var why []string
			for _, sf := range u.NextCanary.Shortfalls {
				why = append(why, sf.Message)
			}
			add("update.capacity", alert.Warn, "Sem recurso para o próximo canário", strings.Join(why, "; "))
		}
	}
	a.longevityAlarms(st.Long, add)
	if a.mailSt.LastError != "" {
		add("mail.failed", alert.Warn, "Envio de e-mail falhando", a.mailSt.LastError)
	}
	for i, e := range errs {
		add(fmt.Sprintf("ops.error.%d", i), alert.Warn, "Falha numa verificação do possessio-ops", e)
	}
	return out
}

// maybeReport sends the daily report once per day, at the configured hour.
func (a *Agent) maybeReport(ctx context.Context, st Status) {
	s := a.cfg.SMTP
	if s == nil || s.ReportHour == nil || st.At.Hour() != *s.ReportHour {
		return
	}
	day := st.At.Format("2006-01-02")
	if a.lastReport == day {
		return
	}
	if a.send(ctx, Report(st), "report") {
		a.lastReport = day
	}
}

// Report is the daily report: health, versions, latency, machine and every
// storage kind with its oldest record (BK-OP27).
func Report(st Status) alert.Message {
	var b strings.Builder
	fmt.Fprintf(&b, "Relatório diário de %s (%s)\n\n", st.Host, st.At.Format("2006-01-02 15:04 UTC"))
	fmt.Fprintf(&b, "Saúde: %s; alarmes ativos: %d\n", map[string]string{"ok": "normal", "warn": "com avisos", "critical": "crítica"}[st.Health], len(st.Alarms))
	for _, al := range st.Alarms {
		fmt.Fprintf(&b, "  - %s: %s\n", al.Title, al.Detail)
	}
	fmt.Fprintf(&b, "\nLatência das aplicações protegidas: p50 %s, p99 %s, %.2f%% de falhas nas sondas\n",
		st.Latency.P50.Round(time.Millisecond), st.Latency.P99.Round(time.Millisecond), st.Latency.ErrorRate*100)
	if u := st.Update; u != nil {
		fmt.Fprintf(&b, "\nVersão em execução: %s (%s)\n", u.Current.Version, u.Phase)
		if u.Candidate != nil {
			fmt.Fprintf(&b, "Canário: %s em %d%%\n", u.Candidate.Version, u.Percent)
		}
		for _, bad := range u.Bad {
			fmt.Fprintf(&b, "Marcada como ruim: %s (%s)\n", bad.Version, bad.Reason)
		}
	}
	m := st.Machine
	fmt.Fprintf(&b, "\nMáquina: %d núcleos, carga %.2f; memória disponível %s de %s; disco livre %s de %s\n",
		m.CPUs, m.Load1, capacity.Human(m.MemAvailable), capacity.Human(m.Mem), capacity.Human(m.DiskFree), capacity.Human(m.DiskTotal))
	if lg := st.Long; lg != nil {
		b.WriteString("\nLongo prazo:\n")
		if lg.OS != nil && lg.OS.Known {
			fmt.Fprintf(&b, "  sistema %s %s, suporte até %s (%d dias)\n", lg.OS.ID, lg.OS.Version, lg.OS.EOL.Format("2006-01-02"), lg.OS.DaysLeft)
		}
		for _, w := range lg.Watch {
			if w.Error == "" {
				fmt.Fprintf(&b, "  %s %s vence em %s (%d dias)\n", w.Kind, w.Name, w.NotAfter.Format("2006-01-02"), w.DaysLeft)
			}
		}
		if lg.ClockMeasured {
			fmt.Fprintf(&b, "  relógio: diferença de %s\n", lg.ClockSkew.Round(time.Second))
		}
		if v := lg.Trends.DiskFullDays; v != nil {
			fmt.Fprintf(&b, "  disco: reserva atingida em %.0f dias no ritmo atual\n", *v)
		}
		if r := lg.Database; r != nil {
			fmt.Fprintf(&b, "  banco: %s; %d observações antigas removidas\n", capacity.Human(r.DatabaseBytes), r.Removed)
		}
		fmt.Fprintf(&b, "  versão em execução há %d dias; %d dias de histórico de tendência\n", lg.VersionAgeDays, lg.Trends.Days)
	}
	b.WriteString("\nArmazenamento por tipo (uso / cota, registro mais antigo, dias que a cota guarda):\n")
	kinds := append([]quota.Status(nil), st.Storage.Kinds...)
	sort.Slice(kinds, func(i, j int) bool { return kinds[i].Kind < kinds[j].Kind })
	for _, k := range kinds {
		oldest := "sem registros"
		if !k.Oldest.IsZero() {
			oldest = k.Oldest.Format("2006-01-02")
		}
		cover := "ritmo ainda desconhecido"
		if k.CoverDays > 0 {
			cover = fmt.Sprintf("%.0f dias", k.CoverDays)
		}
		fmt.Fprintf(&b, "  %-13s %s / %s, mais antigo %s, %s\n", k.Kind, capacity.Human(k.Bytes), capacity.Human(k.Quota), oldest, cover)
	}
	return alert.Message{Subject: fmt.Sprintf("[Possessio %s] relatório diário: %s", st.Host, st.Health), Body: b.String()}
}

// writeStatus replaces the status atomically.
func writeStatus(path string, st Status, mode os.FileMode) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// SendNow sends one message outside the alarm rhythm (mail-test, report).
func (a *Agent) SendNow(ctx context.Context, m alert.Message) error {
	if a.mail == nil {
		return errors.New("ops: e-mail não configurado")
	}
	err := a.mail.Send(ctx, m)
	if err != nil {
		a.audit("ops.mail.failed", audit.Field{K: "what", V: "manual"}, audit.Field{K: "error", V: err.Error()})
		return err
	}
	a.audit("ops.mail.sent", audit.Field{K: "what", V: "manual"}, audit.Field{K: "subject", V: m.Subject})
	return nil
}

// Resume ends an update hold after an operator fixed the stack by hand.
func (a *Agent) Resume(running rollout.Release) error {
	if a.guard == nil {
		return errors.New("ops: seção update ausente")
	}
	if err := a.guard.Resume(running); err != nil {
		return err
	}
	a.audit("ops.update.resumed", audit.Field{K: "version", V: running.Version})
	return nil
}
