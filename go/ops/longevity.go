// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ops

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/ops/alert"
	"possessiosec.com/possessio/go/ops/dbmaint"
	"possessiosec.com/possessio/go/ops/osinfo"
	"possessiosec.com/possessio/go/ops/rollout"
	"possessiosec.com/possessio/go/ops/trend"
	"possessiosec.com/possessio/go/pki"
)

// The long-term checks (S-0055): what goes wrong only after months or years
// on the same host. Each one feeds an alarm before it becomes an outage.

// Watched is a certificate or CRL file whose dates are watched. Only public
// material: never point it at a key.
type Watched struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Kind  string `json:"kind"` // cert (default) | crl
	Owner string `json:"owner"`
}

// Database is the maintenance connection (role possessio_maint).
type Database struct {
	URLFile         string `json:"url_file"` // postgres URL with the password, file 0600
	ObservationDays int    `json:"observation_days,omitempty"`
	Every           string `json:"every,omitempty"` // default 24h
}

// AutoRestart restarts a gate or edge that stopped answering (BK-LG40).
type AutoRestart struct {
	Disabled   bool   `json:"disabled,omitempty"`
	After      string `json:"after,omitempty"`        // default 5m
	MaxPerHour int    `json:"max_per_hour,omitempty"` // default 3
}

// Longevity is the ops.json section.
type Longevity struct {
	Watch            []Watched    `json:"watch,omitempty"`
	OSRelease        string       `json:"os_release,omitempty"` // host /etc/os-release mounted read-only
	OSSupport        string       `json:"os_support,omitempty"` // deploy/hardening/os-support.txt
	StaleVersionDays int          `json:"stale_version_days,omitempty"`
	ClockSkewWarn    string       `json:"clock_skew_warn,omitempty"`
	ClockSkewCrit    string       `json:"clock_skew_crit,omitempty"`
	InodeFreeWarnPct float64      `json:"inode_free_warn_pct,omitempty"`
	InodeFreeCritPct float64      `json:"inode_free_crit_pct,omitempty"`
	Database         *Database    `json:"database,omitempty"`
	AutoRestart      *AutoRestart `json:"auto_restart,omitempty"`
}

func (l *Longevity) validate() error {
	names := map[string]bool{}
	for _, w := range l.Watch {
		if w.Name == "" || names[w.Name] || strings.ContainsAny(w.Name, "\r\n") {
			return fmt.Errorf("ops: watch: nome vazio ou repetido %q", w.Name)
		}
		names[w.Name] = true
		if err := absDir("watch."+w.Name, w.Path); err != nil {
			return err
		}
		if w.Kind != "" && w.Kind != "cert" && w.Kind != "crl" {
			return fmt.Errorf("ops: watch.%s: kind cert ou crl", w.Name)
		}
		if strings.TrimSpace(w.Owner) == "" {
			return fmt.Errorf("ops: watch.%s sem responsável (owner)", w.Name)
		}
		if strings.Contains(strings.ToLower(filepath.Base(w.Path)), "key") {
			return fmt.Errorf("ops: watch.%s parece uma chave: só certificados e CRLs", w.Name)
		}
	}
	for n, p := range map[string]string{"os_release": l.OSRelease, "os_support": l.OSSupport} {
		if p != "" {
			if err := absDir("longevity."+n, p); err != nil {
				return err
			}
		}
	}
	if (l.OSRelease == "") != (l.OSSupport == "") {
		return errors.New("ops: os_release e os_support andam juntos")
	}
	if _, err := dur(l.ClockSkewWarn, 30*time.Second); err != nil {
		return err
	}
	if _, err := dur(l.ClockSkewCrit, 2*time.Minute); err != nil {
		return err
	}
	if l.StaleVersionDays < 0 || l.InodeFreeWarnPct < 0 || l.InodeFreeCritPct < 0 {
		return errors.New("ops: limites negativos em longevity")
	}
	if d := l.Database; d != nil {
		if err := absDir("database.url_file", d.URLFile); err != nil {
			return err
		}
		if d.ObservationDays < 0 || d.ObservationDays > 400 {
			return errors.New("ops: database.observation_days entre 1 e 400")
		}
		if _, err := dur(d.Every, 24*time.Hour); err != nil {
			return err
		}
	}
	if r := l.AutoRestart; r != nil {
		if _, err := dur(r.After, 5*time.Minute); err != nil {
			return err
		}
		if r.MaxPerHour < 0 || r.MaxPerHour > 12 {
			return errors.New("ops: auto_restart.max_per_hour entre 1 e 12")
		}
	}
	return nil
}

// WatchState is one watched certificate or CRL.
type WatchState struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	Subject  string    `json:"subject,omitempty"`
	NotAfter time.Time `json:"not_after,omitempty"` // CRL: next update
	DaysLeft int64     `json:"days_left"`
	Level    string    `json:"level"` // ok | warn | critical
	Error    string    `json:"error,omitempty"`
}

// OSState is the host system and its end of support.
type OSState struct {
	ID       string    `json:"id"`
	Version  string    `json:"version"`
	EOL      time.Time `json:"eol,omitempty"`
	DaysLeft int64     `json:"days_left"`
	Known    bool      `json:"known"`
}

// Trends are the projections from the daily series; nil = not enough days.
type Trends struct {
	Days         int      `json:"days"` // days of history kept
	DiskFullDays *float64 `json:"disk_full_days,omitempty"`
	MemDropPct   *float64 `json:"mem_drop_pct,omitempty"` // points of total memory lost in 30 days
	P99Ratio     *float64 `json:"p99_ratio,omitempty"`    // last 7 days / the 30 before
	DBFullDays   *float64 `json:"db_full_days,omitempty"`
}

// RestartEvent is one automatic restart.
type RestartEvent struct {
	At      time.Time `json:"at"`
	Service string    `json:"service"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
}

// LongevityStatus goes into ops-status.json.
type LongevityStatus struct {
	Watch          []WatchState      `json:"watch"`
	OS             *OSState          `json:"os,omitempty"`
	ClockSkew      time.Duration     `json:"clock_skew_ns"`
	ClockMeasured  bool              `json:"clock_measured"`
	Inodes         int64             `json:"inodes"`
	InodesFree     int64             `json:"inodes_free"`
	VersionAgeDays int               `json:"version_age_days"`
	Trends         Trends            `json:"trends"`
	Database       *dbmaint.Report   `json:"database,omitempty"`
	Restarts       []RestartEvent    `json:"restarts"`
	GaveUp         map[string]string `json:"gave_up,omitempty"` // service -> why automatic restart stopped
}

// longState is the agent's memory between rounds.
type longState struct {
	trend      *trend.Store
	lastDB     time.Time
	db         *dbmaint.Report
	downSince  map[string]time.Time
	restarts   []RestartEvent
	gaveUp     map[string]string
	openDB     func(ctx context.Context, dsn string) (dbmaint.DB, func(), error)
	restartReq func(ctx context.Context, service string, running rollout.Release) error
}

func (a *Agent) longevity() *Longevity {
	if a.cfg.Longevity == nil {
		return &Longevity{}
	}
	return a.cfg.Longevity
}

func (a *Agent) initLongevity() error {
	t, err := trend.Open(filepath.Join(a.cfg.StateDir, "trend.json"))
	if err != nil {
		return err
	}
	a.long = &longState{trend: t, downSince: map[string]time.Time{}, gaveUp: map[string]string{},
		openDB: func(ctx context.Context, dsn string) (dbmaint.DB, func(), error) {
			p, err := dbmaint.Open(ctx, dsn)
			if err != nil {
				return nil, nil, err
			}
			return p, p.Close, nil
		}}
	if a.cfg.Update != nil {
		fs := rollout.FileSwitcher{Dir: a.cfg.Update.SwitchDir, Timeout: 2 * time.Minute}
		a.long.restartReq = fs.Restart
	}
	return nil
}

func watchFile(w Watched, now time.Time) []WatchState {
	kind := w.Kind
	if kind == "" {
		kind = "cert"
	}
	fail := func(err error) []WatchState {
		return []WatchState{{Name: w.Name, Kind: kind, Level: alert.Critical, Error: err.Error()}}
	}
	b, err := os.ReadFile(filepath.Clean(w.Path))
	if err != nil {
		return fail(err)
	}
	var ders [][]byte
	for rest := b; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if strings.Contains(blk.Type, "PRIVATE KEY") {
			return fail(errors.New("o arquivo tem uma chave privada; aponte só o certificado"))
		}
		ders = append(ders, blk.Bytes)
	}
	if len(ders) == 0 {
		ders = [][]byte{b} // DER
	}
	if kind == "crl" {
		crl, err := x509.ParseRevocationList(ders[0])
		if err != nil {
			return fail(err)
		}
		left := crl.NextUpdate.Sub(now)
		st := WatchState{Name: w.Name, Kind: kind, NotAfter: crl.NextUpdate.UTC(), DaysLeft: int64(math.Floor(left.Hours() / 24)), Level: "ok"}
		switch {
		case left <= 0:
			st.Level = alert.Critical // stale CRL: revocation stops being enforced
		case left <= time.Hour:
			st.Level = alert.Warn
		}
		return []WatchState{st}
	}
	var out []WatchState
	var inv pki.Inventory
	certs := map[string]*x509.Certificate{}
	for i, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fail(err)
		}
		id := w.Name
		if len(ders) > 1 {
			id = fmt.Sprintf("%s#%d", w.Name, i+1)
		}
		certs[id] = c
		inv.Items = append(inv.Items, pki.ItemOf(id, kind, w.Owner, c))
	}
	levels := map[string]string{}
	for _, al := range inv.Alarms(now) { // 60, 30 and 7 days (BK-A41..A43)
		switch al.Level {
		case pki.Critical:
			levels[al.ItemID] = alert.Critical
		case pki.WarningLevel, pki.Notice:
			if levels[al.ItemID] == "" {
				levels[al.ItemID] = alert.Warn
			}
		}
	}
	for _, it := range inv.Items {
		lv := levels[it.ID]
		if lv == "" {
			lv = "ok"
		}
		out = append(out, WatchState{Name: it.ID, Kind: kind, Subject: certs[it.ID].Subject.CommonName, NotAfter: it.NotAfter.UTC(),
			DaysLeft: int64(math.Floor(it.NotAfter.Sub(now).Hours() / 24)), Level: lv})
	}
	return out
}

func (a *Agent) osState(now time.Time) (*OSState, error) {
	l := a.longevity()
	if l.OSRelease == "" {
		return nil, nil
	}
	rf, err := os.Open(filepath.Clean(l.OSRelease))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rf.Close() }()
	rel, err := osinfo.ParseRelease(rf)
	if err != nil {
		return nil, err
	}
	tf, err := os.Open(filepath.Clean(l.OSSupport))
	if err != nil {
		return nil, err
	}
	defer func() { _ = tf.Close() }()
	tab, err := osinfo.ParseTable(tf)
	if err != nil {
		return nil, err
	}
	st := &OSState{ID: rel.ID, Version: rel.Version}
	if eol, ok := osinfo.EOL(tab, rel); ok {
		st.EOL, st.Known = eol, true
		st.DaysLeft = int64(math.Floor(eol.Sub(now).Hours() / 24))
	}
	return st, nil
}

// longevityRound runs the long-term checks and returns their status and the
// errors to report as agent check failures.
func (a *Agent) longevityRound(ctx context.Context, st *Status) (*LongevityStatus, []string) {
	now := st.At
	l := a.longevity()
	ls := &LongevityStatus{Watch: []WatchState{}, Inodes: st.Machine.Inodes, InodesFree: st.Machine.InodesFree}
	var errs []string
	for _, w := range l.Watch {
		ls.Watch = append(ls.Watch, watchFile(w, now)...)
	}
	if o, err := a.osState(now); err != nil {
		errs = append(errs, "sistema operacional: "+err.Error())
	} else {
		ls.OS = o
	}
	for _, p := range st.Probes {
		if p.HasSkew && (!ls.ClockMeasured || absDur(p.Skew) > absDur(ls.ClockSkew)) {
			ls.ClockSkew, ls.ClockMeasured = p.Skew, true
		}
	}
	if u := st.Update; u != nil && a.guard != nil {
		if since := a.guard.State().CurrentSince; !since.IsZero() {
			ls.VersionAgeDays = int(now.Sub(since).Hours() / 24)
		}
	}
	// Daily series (BK-LG20..LG23).
	ts := a.long.trend
	m := st.Machine
	if m.DiskTotal > 0 {
		ts.Add("disk_free", now, float64(m.DiskFree))
	}
	if m.MemAvailable > 0 {
		ts.Add("mem_available", now, float64(m.MemAvailable))
	}
	if st.Latency.Samples > 0 && st.Latency.P99 > 0 {
		ts.Add("p99_ms", now, float64(st.Latency.P99)/float64(time.Millisecond))
	}
	// Database maintenance once per period (BK-LG10..LG12).
	if d := l.Database; d != nil {
		every, _ := dur(d.Every, 24*time.Hour)
		if a.long.lastDB.IsZero() || now.Sub(a.long.lastDB) >= every {
			a.long.lastDB = now
			r := a.dbRound(ctx, d, now)
			a.long.db = &r
			if r.Removed > 0 || r.Error != "" {
				a.audit("ops.db.maintenance", audit.Field{K: "removed", V: r.Removed}, audit.Field{K: "before", V: r.Before.Format(time.RFC3339)},
					audit.Field{K: "complete", V: r.Complete}, audit.Field{K: "error", V: r.Error})
			}
		}
		if a.long.db != nil && a.long.db.DatabaseBytes > 0 {
			ts.Add("db_bytes", now, float64(a.long.db.DatabaseBytes))
		}
	}
	ls.Database = a.long.db
	ls.Trends = a.trends(now, m)
	if err := ts.Save(); err != nil {
		errs = append(errs, "tendências: "+err.Error())
	}
	a.autoRestart(ctx, st, now)
	ls.Restarts = append([]RestartEvent{}, a.long.restarts...)
	if len(a.long.gaveUp) > 0 {
		ls.GaveUp = map[string]string{}
		for k, v := range a.long.gaveUp {
			ls.GaveUp[k] = v
		}
	}
	return ls, errs
}

func (a *Agent) dbRound(ctx context.Context, d *Database, now time.Time) dbmaint.Report {
	b, err := os.ReadFile(filepath.Clean(d.URLFile))
	if err != nil {
		return dbmaint.Report{At: now, Error: "url_file: " + err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	db, closeDB, err := a.long.openDB(ctx, strings.TrimSpace(string(b)))
	if err != nil {
		return dbmaint.Report{At: now, Error: err.Error()}
	}
	defer closeDB()
	return dbmaint.Run(ctx, db, dbmaint.Policy{ObservationDays: d.ObservationDays}, now)
}

func ptr(v float64) *float64 { return &v }

func (a *Agent) trends(now time.Time, m Machine) Trends {
	ts := a.long.trend
	var t Trends
	for _, l := range ts.Series {
		if len(l) > t.Days {
			t.Days = len(l)
		}
	}
	if days := ts.Last("disk_free", 30, now); len(days) >= 7 {
		if slope, last, ok := trend.Slope(days, func(d trend.Day) float64 { return d.Min }, 7); ok {
			if v := trend.DaysUntil(last, slope, float64(a.prof.DiskReserve), false); !math.IsInf(v, 1) {
				t.DiskFullDays = ptr(v)
			}
		}
	}
	if days := ts.Last("mem_available", 30, now); len(days) >= 14 && m.Mem > 0 {
		var first, last []float64
		for i, d := range days {
			if i < 7 {
				first = append(first, d.Min)
			}
			if i >= len(days)-7 {
				last = append(last, d.Min)
			}
		}
		drop := (trend.Median(first) - trend.Median(last)) * 100 / float64(m.Mem)
		t.MemDropPct = ptr(drop)
	}
	if days := ts.Last("p99_ms", 37, now); len(days) >= 14 {
		var recent, before []float64
		for i, d := range days {
			if i >= len(days)-7 {
				recent = append(recent, d.Avg())
			} else {
				before = append(before, d.Avg())
			}
		}
		if b := trend.Median(before); b > 0 {
			r := trend.Median(recent) / b
			t.P99Ratio = ptr(r)
		}
	}
	if q, ok := a.prof.Quota("postgres"); ok {
		if days := ts.Last("db_bytes", 30, now); len(days) >= 7 {
			if slope, last, ok := trend.Slope(days, func(d trend.Day) float64 { return d.Max }, 7); ok {
				if v := trend.DaysUntil(last, slope, float64(q.Bytes), true); !math.IsInf(v, 1) {
					t.DBFullDays = ptr(v)
				}
			}
		}
	}
	return t
}

// autoRestart restarts a gate or edge that has not answered for a while,
// at most MaxPerHour times per hour, never during an update (BK-LG40,
// option A: the protection is never switched off).
func (a *Agent) autoRestart(ctx context.Context, st *Status, now time.Time) {
	cfg := a.longevity().AutoRestart
	if a.long.restartReq == nil || (cfg != nil && cfg.Disabled) {
		return
	}
	after, maxH := 5*time.Minute, 3
	if cfg != nil {
		after, _ = dur(cfg.After, 5*time.Minute)
		if cfg.MaxPerHour > 0 {
			maxH = cfg.MaxPerHour
		}
	}
	down := map[string]bool{}
	for _, p := range st.Probes {
		svc := p.Target.Service
		if svc == "" || p.Target.Side != rollout.SideStable {
			continue
		}
		if p.ConsecutiveBad >= 3 {
			down[svc] = true
		}
	}
	for svc := range a.long.downSince {
		if !down[svc] {
			delete(a.long.downSince, svc)
			delete(a.long.gaveUp, svc)
		}
	}
	busy := a.guard != nil && a.guard.State().Phase != rollout.PhaseIdle
	for svc := range down {
		since, ok := a.long.downSince[svc]
		if !ok {
			a.long.downSince[svc] = now
			continue
		}
		if busy || now.Sub(since) < after {
			continue
		}
		n := 0
		for _, r := range a.long.restarts {
			if r.Service == svc && now.Sub(r.At) < time.Hour {
				n++
			}
		}
		if n >= maxH {
			a.long.gaveUp[svc] = fmt.Sprintf("%d reinícios na última hora sem voltar a responder", n)
			continue
		}
		var running rollout.Release
		if a.guard != nil {
			running = a.guard.State().Current
		}
		err := a.long.restartReq(ctx, svc, running)
		ev := RestartEvent{At: now, Service: svc, OK: err == nil}
		if err != nil {
			ev.Error = err.Error()
		}
		a.long.restarts = append(a.long.restarts, ev)
		if len(a.long.restarts) > 20 {
			a.long.restarts = a.long.restarts[len(a.long.restarts)-20:]
		}
		a.long.downSince[svc] = now // give the restart its own grace period
		a.audit("ops.restart", audit.Field{K: "service", V: svc}, audit.Field{K: "ok", V: ev.OK}, audit.Field{K: "error", V: ev.Error})
	}
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// longevityAlarms adds the long-term alarms (BK-LG50).
func (a *Agent) longevityAlarms(ls *LongevityStatus, add func(key, sev, title, detail string)) {
	if ls == nil {
		return
	}
	l := a.longevity()
	for _, w := range ls.Watch {
		switch {
		case w.Error != "":
			add("watch."+w.Name, alert.Critical, "Não foi possível ler "+w.Name, w.Error)
		case w.Level == "ok":
		case w.Kind == "crl":
			add("watch."+w.Name, w.Level, "CRL vencendo: "+w.Name, "próxima atualização "+w.NotAfter.Format(time.RFC3339)+": sem CRL nova a revogação deixa de valer")
		default:
			add("watch."+w.Name, w.Level, "Certificado vencendo: "+w.Name, fmt.Sprintf("vence em %d dias (%s)", w.DaysLeft, w.NotAfter.Format("2006-01-02")))
		}
	}
	if o := ls.OS; o != nil {
		switch {
		case !o.Known:
			add("os.support", alert.Warn, "Sistema fora da tabela de suporte", o.ID+" "+o.Version+": sem data de fim de suporte conhecida")
		case o.DaysLeft <= 30:
			add("os.support", alert.Critical, "Fim do suporte do sistema operacional", fmt.Sprintf("%s %s: suporte termina em %s (%d dias); migre o host", o.ID, o.Version, o.EOL.Format("2006-01-02"), o.DaysLeft))
		case o.DaysLeft <= 180:
			add("os.support", alert.Warn, "Fim do suporte do sistema operacional chegando", fmt.Sprintf("%s %s: suporte termina em %s (%d dias)", o.ID, o.Version, o.EOL.Format("2006-01-02"), o.DaysLeft))
		}
	}
	if ls.ClockMeasured {
		warn, _ := dur(l.ClockSkewWarn, 30*time.Second)
		crit, _ := dur(l.ClockSkewCrit, 2*time.Minute)
		s := absDur(ls.ClockSkew)
		switch {
		case s >= crit:
			add("clock.skew", alert.Critical, "Relógio fora de hora", fmt.Sprintf("diferença de %s para os servidores sondados: assinaturas e tokens começam a falhar", ls.ClockSkew.Round(time.Second)))
		case s >= warn:
			add("clock.skew", alert.Warn, "Relógio desviando", fmt.Sprintf("diferença de %s para os servidores sondados", ls.ClockSkew.Round(time.Second)))
		}
	}
	if ls.Inodes > 0 {
		wp, cp := l.InodeFreeWarnPct, l.InodeFreeCritPct
		if wp == 0 {
			wp = 10
		}
		if cp == 0 {
			cp = 5
		}
		free := pct(ls.InodesFree, ls.Inodes)
		switch {
		case free < cp:
			add("disk.inodes", alert.Critical, "Inodes quase esgotados", fmt.Sprintf("%.1f%% livres: o disco recusa arquivos novos mesmo com espaço", free))
		case free < wp:
			add("disk.inodes", alert.Warn, "Poucos inodes livres", fmt.Sprintf("%.1f%% livres", free))
		}
	}
	stale := l.StaleVersionDays
	if stale == 0 {
		stale = 90
	}
	if ls.VersionAgeDays >= stale {
		add("update.stale", alert.Warn, "Versão sem atualizar", fmt.Sprintf("a mesma versão roda há %d dias: confira se o canal de atualização está chegando", ls.VersionAgeDays))
	}
	t := ls.Trends
	if v := t.DiskFullDays; v != nil {
		switch {
		case *v < 7:
			add("trend.disk", alert.Critical, "Disco esgota em dias", fmt.Sprintf("no ritmo dos últimos 30 dias, a reserva final é atingida em %.0f dias", *v))
		case *v < 30:
			add("trend.disk", alert.Warn, "Disco esgota em semanas", fmt.Sprintf("no ritmo dos últimos 30 dias, a reserva final é atingida em %.0f dias", *v))
		}
	}
	if v := t.MemDropPct; v != nil && *v >= 20 {
		add("trend.memory", alert.Warn, "Memória disponível caindo aos poucos", fmt.Sprintf("caiu %.0f pontos da memória total em 30 dias: possível vazamento num serviço de longa duração", *v))
	}
	if v := t.P99Ratio; v != nil && *v >= 1.5 {
		add("trend.p99", alert.Warn, "Latência piorando com o tempo", fmt.Sprintf("p99 dos últimos 7 dias é %.1fx o dos 30 dias anteriores", *v))
	}
	if v := t.DBFullDays; v != nil && *v < 60 {
		sev := alert.Warn
		if *v < 7 {
			sev = alert.Critical
		}
		add("trend.db", sev, "Banco cresce além da cota", fmt.Sprintf("no ritmo atual o banco passa a cota em %.0f dias", *v))
	}
	if r := ls.Database; r != nil && r.Error != "" {
		add("db.maintenance", alert.Warn, "Manutenção do banco falhou", r.Error)
	}
	for svc, why := range ls.GaveUp {
		add("restart."+svc, alert.Critical, "Reinício automático não resolveu: "+svc, why+"; precisa de uma pessoa")
	}
}
