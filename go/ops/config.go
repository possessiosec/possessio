// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package ops is the operations agent of the protection host (S-0047): every
// round it measures the machine, keeps each kind of data inside its disk
// share, probes health and latency, drives the update guard, raises alarms
// by e-mail and writes the status the console shows. It reads the components'
// files and health endpoints; it never reads request bodies or records.
package ops

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/ops/alert"
	"possessiosec.com/possessio/go/ops/capacity"
	"possessiosec.com/possessio/go/ops/rollout"
)

// KindDir says where one kind of data lives on this host.
type KindDir struct {
	Dir      string  `json:"dir"`
	Pattern  string  `json:"pattern,omitempty"`
	WarnDays float64 `json:"warn_days,omitempty"`
}

// Thresholds of the host alarms. Percentages are of the total.
type Thresholds struct {
	DiskFreeWarnPct  float64 `json:"disk_free_warn_pct"`
	DiskFreeCritPct  float64 `json:"disk_free_crit_pct"`
	MemAvailWarnPct  float64 `json:"mem_avail_warn_pct"`
	MemAvailCritPct  float64 `json:"mem_avail_crit_pct"`
	LoadWarnPerCore  float64 `json:"load_warn_per_core"`
	LoadCritPerCore  float64 `json:"load_crit_per_core"`
	LatencyWarnMs    int     `json:"latency_p99_warn_ms"`
	LatencyCritMs    int     `json:"latency_p99_crit_ms"`
	ProbeErrWarnRate float64 `json:"probe_error_warn_rate"`
}

func (t Thresholds) defaults() Thresholds {
	d := Thresholds{15, 5, 10, 5, 0.9, 1.5, 500, 2000, 0.05}
	if t.DiskFreeWarnPct == 0 {
		t.DiskFreeWarnPct = d.DiskFreeWarnPct
	}
	if t.DiskFreeCritPct == 0 {
		t.DiskFreeCritPct = d.DiskFreeCritPct
	}
	if t.MemAvailWarnPct == 0 {
		t.MemAvailWarnPct = d.MemAvailWarnPct
	}
	if t.MemAvailCritPct == 0 {
		t.MemAvailCritPct = d.MemAvailCritPct
	}
	if t.LoadWarnPerCore == 0 {
		t.LoadWarnPerCore = d.LoadWarnPerCore
	}
	if t.LoadCritPerCore == 0 {
		t.LoadCritPerCore = d.LoadCritPerCore
	}
	if t.LatencyWarnMs == 0 {
		t.LatencyWarnMs = d.LatencyWarnMs
	}
	if t.LatencyCritMs == 0 {
		t.LatencyCritMs = d.LatencyCritMs
	}
	if t.ProbeErrWarnRate == 0 {
		t.ProbeErrWarnRate = d.ProbeErrWarnRate
	}
	return t
}

// SMTP is the mail section of the config; the password comes from a file.
type SMTP struct {
	alert.SMTPConfig
	PasswordFile string `json:"password_file,omitempty"`
	CAFile       string `json:"ca_file,omitempty"`
	RepeatHours  int    `json:"repeat_hours,omitempty"`
	MaxPerHour   int    `json:"max_per_hour,omitempty"`
	ReportHour   *int   `json:"report_hour_utc,omitempty"` // nil: no daily report
}

// Update is the update guard section.
type Update struct {
	Dir       string          `json:"dir"`        // state.json, bad.json, offer.json
	SwitchDir string          `json:"switch_dir"` // requests to the stack executor, see rollout.FileSwitcher
	Current   rollout.Release `json:"current"`    // only for the very first run
	StageMin  string          `json:"stage_min,omitempty"`
	Observe   string          `json:"observe,omitempty"`
	// Strategy: "canary" (default; the executor runs both versions and
	// splits traffic) or "in-place" (single-host Compose: the executor
	// replaces the stack at once and the guard judges the new version
	// against the baseline measured before the switch).
	Strategy string `json:"strategy,omitempty"`
}

// Config is ops.json.
type Config struct {
	HostName     string             `json:"host_name"`
	DataDir      string             `json:"data_dir"`
	CapacityConf string             `json:"capacity_conf"`
	Compose      []string           `json:"compose"`
	Kinds        map[string]KindDir `json:"kinds"`
	// MeasureOnly: every kind is measured and alarmed, none is rotated. The
	// installer writes it: the agent there has no write access to the data.
	MeasureOnly bool   `json:"measure_only,omitempty"`
	PauseFlag   string `json:"pause_flag,omitempty"`
	// ReleaseEnv is the release.env of the running bundle; only
	// POSSESSIO_VERSION is read, each round, for the status.
	ReleaseEnv string           `json:"release_env,omitempty"`
	StateDir   string           `json:"state_dir"` // status file, audit trail and its key
	Interval   string           `json:"interval,omitempty"`
	Probes     []rollout.Target `json:"probes"`
	ProbeCA    string           `json:"probe_ca,omitempty"`
	Thresholds Thresholds       `json:"thresholds"`
	SMTP       *SMTP            `json:"smtp,omitempty"`
	Update     *Update          `json:"update,omitempty"`
	Longevity  *Longevity       `json:"longevity,omitempty"`
}

func dur(s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("ops: duração inválida %q", s)
	}
	return d, nil
}

func absDir(name, p string) error {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("ops: %s precisa ser um caminho absoluto limpo", name)
	}
	return nil
}

// LoadConfig reads ops.json strictly: unknown fields are an error.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, errors.New("ops: configuração grande demais")
	}
	// Duplicados, UTF-8 inválido, dados depois do objeto e aninhamento fundo são recusados antes de decodificar.
	if _, err := jsonstrict.ParseObject(string(b)); err != nil {
		return nil, fmt.Errorf("ops: %s não é um objeto JSON estrito", filepath.Base(path))
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("ops: %s: %w", path, err)
	}
	return &c, c.validate()
}

func (c *Config) validate() error {
	if c.HostName == "" || strings.ContainsAny(c.HostName, "\r\n") || len(c.HostName) > 64 {
		return errors.New("ops: host_name inválido")
	}
	for name, p := range map[string]string{"data_dir": c.DataDir, "capacity_conf": c.CapacityConf, "state_dir": c.StateDir} {
		if err := absDir(name, p); err != nil {
			return err
		}
	}
	if len(c.Compose) == 0 {
		return errors.New("ops: informe ao menos um compose")
	}
	for _, p := range c.Compose {
		if err := absDir("compose", p); err != nil {
			return err
		}
	}
	for k, d := range c.Kinds {
		if err := absDir("kinds."+k, d.Dir); err != nil {
			return err
		}
		if d.Pattern != "" {
			if _, err := filepath.Match(d.Pattern, "x"); err != nil {
				return fmt.Errorf("ops: padrão inválido em kinds.%s", k)
			}
		}
	}
	if c.PauseFlag != "" {
		if err := absDir("pause_flag", c.PauseFlag); err != nil {
			return err
		}
	}
	if c.ReleaseEnv != "" {
		if err := absDir("release_env", c.ReleaseEnv); err != nil {
			return err
		}
	}
	if _, err := dur(c.Interval, time.Minute); err != nil {
		return err
	}
	names := map[string]bool{}
	for _, p := range c.Probes {
		if err := p.Validate(); err != nil {
			return err
		}
		if names[p.Name] {
			return fmt.Errorf("ops: sonda repetida %s", p.Name)
		}
		names[p.Name] = true
	}
	if c.SMTP != nil {
		if c.SMTP.ReportHour != nil && (*c.SMTP.ReportHour < 0 || *c.SMTP.ReportHour > 23) {
			return errors.New("ops: report_hour_utc fora de 0..23")
		}
		if err := c.SMTP.SMTPConfig.Validate(); err != nil {
			return err
		}
	}
	if c.Longevity != nil {
		if err := c.Longevity.validate(); err != nil {
			return err
		}
	}
	if u := c.Update; u != nil {
		if err := absDir("update.dir", u.Dir); err != nil {
			return err
		}
		if err := absDir("update.switch_dir", u.SwitchDir); err != nil {
			return err
		}
		if err := u.Current.Validate(); err != nil {
			return err
		}
		if _, err := dur(u.StageMin, 30*time.Minute); err != nil {
			return err
		}
		if _, err := dur(u.Observe, 48*time.Hour); err != nil {
			return err
		}
		switch u.Strategy {
		case "", rollout.StrategyCanary, rollout.StrategyInPlace:
		default:
			return fmt.Errorf("ops: update.strategy %q inválida (canary ou in-place)", u.Strategy)
		}
	}
	return nil
}

// Profile loads capacity.conf and the compose files.
func (c *Config) Profile() (capacity.Profile, []capacity.Service, error) {
	f, err := os.Open(filepath.Clean(c.CapacityConf))
	if err != nil {
		return capacity.Profile{}, nil, err
	}
	defer func() { _ = f.Close() }()
	p, err := capacity.ParseProfile(f)
	if err != nil {
		return capacity.Profile{}, nil, err
	}
	var lists [][]capacity.Service
	for i, path := range c.Compose {
		cf, err := os.Open(filepath.Clean(path))
		if err != nil {
			return p, nil, err
		}
		l, err := capacity.ParseComposeOverlay(cf, i > 0)
		_ = cf.Close()
		if err != nil {
			return p, nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		lists = append(lists, l)
	}
	return p, capacity.Enabled(capacity.Merge(lists...), hostSetting), nil
}

// hostSetting is a key of host.env, where the environment wins, as in start.sh.
func hostSetting(name string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	path := os.Getenv("POSSESSIO_HOST_ENV")
	if path == "" {
		path = "/etc/possessio/host.env"
	}
	b, err := readInstallerFile(path)
	if err != nil {
		return ""
	}
	v := ""
	for ln := range strings.Lines(string(b)) {
		if r, ok := strings.CutPrefix(strings.TrimSpace(ln), name+"="); ok {
			v = r
		}
	}
	return v
}

// readInstallerFile reads through the root of the file's directory, as the other tools do: a link
// that leaves the directory is refused.
func readInstallerFile(path string) ([]byte, error) {
	p, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }() // read-only root: nothing to lose on close
	return r.ReadFile(filepath.Base(p))
}
