// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/console/support"
)

// supportCooldown: one package at a time and at most one every 30 seconds:
// building reads up to 24 MiB from disk (BK-SUP09).
const supportCooldown = 30 * time.Second

// SupportLog is a log of the protected application offered to the support
// package (-support-log name=path): a file or a folder of files, read-only.
type SupportLog struct{ Name, Path string }

var (
	tzRe          = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+/-]{0,63}$`)
	supportNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,39}$`)
)

// ValidSupportName says whether n can name an application log in the package.
func ValidSupportName(n string) bool { return supportNameRe.MatchString(n) }

// supportSources lists what the package reads, from the console's own
// configuration only: nothing in the request chooses a path (BK-SUP03).
func (s *Server) supportSources() []support.Source {
	c := s.cfg
	src := []support.Source{
		{Name: "logs/gate-decisoes.log", Path: c.GateLog, Kind: support.KindLog, Role: support.RoleGate, Rotated: true,
			About: "gate decision log, chained: one line per request (rid, route, method, mode, decision, reason, status)"},
		{Name: "logs/waf.log", Path: c.WAFLog, Kind: support.KindLog, Role: support.RoleWAF, Rotated: true,
			About: "possessio-waf: one line per rule match (rule, severity, transaction id, path), mode changes and alarms"},
		{Name: "logs/borda-recusas.log", Path: c.EdgeLog, Kind: support.KindLog, Role: support.RoleEdge, Rotated: true,
			About: "edge (Envoy) refusals: one line per 403/413 with client, code, who refused and request id"},
		{Name: "logs/csp-eventos.log", Path: c.CSPEvents, Kind: support.KindLog, Role: "csp",
			About: "browser policy (CSP) events: reports and promotions"},
		{Name: "logs/sensores-coletor.jsonl", Path: s.collectorPath(), Kind: support.KindLog, Role: support.RoleSensor, Rotated: true,
			About: "sensors of the legacy servers as the collector received them: heartbeats, alarms, fence reports"},
		{Name: "logs/conteineres", Path: c.SupportSpool, Kind: support.KindDir, Role: support.RoleContainer,
			About: "output of each container (edge, WAF, gate, relay, collector...) copied by the server's support-spool"},
		{Name: "auditoria/console", Path: filepath.Join(c.StateDir, "audit"), Kind: support.KindDir, Role: support.RoleAudit,
			About: "the console's audit trail: sign-ins, changes prepared, packages downloaded"},
		{Name: "config/possessio-gate.json", Path: c.GateConfig, Kind: support.KindJSON, Role: support.RoleConfig,
			About: "gate configuration: protected routes and requirements (secrets removed)"},
		{Name: "config/politica-em-vigor.json", Path: c.SyncBundle, Kind: support.KindJSON, Role: support.RoleConfig,
			About: "signed policy bundle the gate applied: mode and requirement of each route"},
		{Name: "config/apps.env", Path: c.AppsFile, Kind: support.KindEnv, Role: support.RoleConfig,
			About: "protected applications: public address, internal server, client address setting, challenge"},
		{Name: "config/ban.env", Path: c.BanFile, Kind: support.KindEnv, Role: support.RoleConfig,
			About: "attacker blocking (fail2ban, Cloudflare): what is watched and thresholds"},
		{Name: "estado/operacao.json", Path: c.OpsStatus, Kind: support.KindJSON, Role: "state",
			About: "possessio-ops status: health, latency, versions, alarms, storage"},
	}
	if c.RemoteSupportDir != "" {
		src = append(src, support.Source{Name: "auditoria/suporte-remoto", Path: c.RemoteSupportDir, Kind: support.KindDir, Role: support.RoleAudit,
			About: "remote support sessions: history and signed recordings (asciicast) of every command and its output"})
	}
	if c.RemoteSupportState != "" {
		src = append(src, support.Source{Name: "auditoria/suporte-remoto-instalacoes.json", Path: filepath.Join(c.RemoteSupportState, rsStateFile),
			Kind: support.KindJSON, Role: support.RoleAudit,
			About: "remote support: download links (who made them, who downloaded, IP, when), installations, access codes per installation, revocations"})
	}
	for i, d := range c.AuditDirs {
		src = append(src, support.Source{Name: "auditoria/outra-" + strconv.Itoa(i+1), Path: d, Kind: support.KindDir, Role: support.RoleAudit,
			About: "another audit trail configured in the console (e.g. telemetry)"})
	}
	for _, a := range c.SupportLogs {
		k := support.KindLog
		name := "logs/aplicacao/" + a.Name + ".log"
		if fi, err := os.Stat(a.Path); err == nil && fi.IsDir() {
			k, name = support.KindDir, "logs/aplicacao/"+a.Name
		}
		src = append(src, support.Source{Name: name, Path: a.Path, Kind: k, Role: support.RoleApp, Rotated: k == support.KindLog,
			About: "protected application's own log (" + a.Name + ")"})
	}
	return src
}

func (s *Server) collectorPath() string {
	if s.cfg.Source == nil {
		return ""
	}
	return s.cfg.Source.Status().Path
}

type supportFile struct {
	Name       string    `json:"name"`
	Role       string    `json:"role"`
	Configured bool      `json:"configured"`
	Present    bool      `json:"present"`
	Bytes      int64     `json:"bytes,omitempty"`
	Modified   time.Time `json:"modified,omitempty"`
}

// supportView serves the support screen: what the package would hold, the
// limits and the last package built (no content).
func (s *Server) supportView(w http.ResponseWriter, r *http.Request, _ string) {
	var files []supportFile
	for _, src := range s.supportSources() {
		f := supportFile{Name: src.Name, Role: src.Role, Configured: src.Path != ""}
		if f.Configured {
			if fi, err := os.Stat(src.Path); err == nil {
				f.Present, f.Modified = true, fi.ModTime().UTC()
				if !fi.IsDir() {
					f.Bytes = fi.Size()
				}
			}
		}
		files = append(files, f)
	}
	v, known := support.ShortVersion(s.cfg.SuiteVersion)
	s.supportMu.Lock()
	last := s.supportLast
	s.supportMu.Unlock()
	out := map[string]interface{}{"files": files, "version": s.cfg.SuiteVersion, "short_version": v, "version_known": known,
		"default_hours": int(support.DefaultPeriod / time.Hour), "min_hours": int(support.MinPeriod / time.Hour), "max_hours": int(support.MaxPeriod / time.Hour),
		"limits":       map[string]int64{"bytes_per_source": support.PerFile, "bytes_total": support.Total, "zip_max_bytes": support.MaxZip},
		"example_name": support.FileName(s.cfg.Now(), time.UTC, s.cfg.SuiteVersion)}
	if last != nil {
		out["last"] = last
	}
	writeJSON(w, http.StatusOK, out)
}

type supportRecord struct {
	At       time.Time `json:"at"`
	Operator string    `json:"operator"`
	Name     string    `json:"name"`
	Hours    int       `json:"hours"`
	Bytes    int       `json:"bytes"`
	SHA256   string    `json:"sha256"`
}

// supportBundle builds and sends the package (BK-SUP01..SUP12): signed-in
// operator, POST from the console's origin with JSON (guard), period capped,
// one at a time, every download in the audit trail with the package's hash.
func (s *Server) supportBundle(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	var in struct {
		Hours int    `json:"hours"`
		TZ    string `json:"tz"`
	}
	if !decodeStrict(r, &in) { // an unknown member is refused: nothing in the request names a file
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if in.Hours == 0 {
		in.Hours = int(support.DefaultPeriod / time.Hour)
	}
	period := time.Duration(in.Hours) * time.Hour
	if period < support.MinPeriod || period > support.MaxPeriod {
		fail(w, http.StatusBadRequest, "hours")
		return
	}
	loc := time.UTC
	if in.TZ != "" && tzRe.MatchString(in.TZ) && !strings.Contains(in.TZ, "..") {
		if l, err := time.LoadLocation(in.TZ); err == nil {
			loc = l
		}
	}
	if !s.supportBusy.TryLock() {
		s.audit("support.bundle", op, "refused", "busy")
		fail(w, http.StatusTooManyRequests, "busy")
		return
	}
	defer s.supportBusy.Unlock()
	now := s.cfg.Now()
	s.supportMu.Lock()
	wait := s.supportLast != nil && now.Sub(s.supportLast.At) < supportCooldown
	s.supportMu.Unlock()
	if wait {
		s.audit("support.bundle", op, "refused", "cooldown")
		fail(w, http.StatusTooManyRequests, "wait")
		return
	}
	res, err := support.Build(support.Options{Now: now, Loc: loc, Period: period, Version: s.cfg.SuiteVersion,
		Sources: s.supportSources(), Docs: s.supportDocs(now), Key: random(32)})
	if err != nil {
		reason := "build_failed"
		if strings.Contains(err.Error(), "limit") {
			reason = "too_large"
		}
		s.audit("support.bundle", op, "error", reason)
		fail(w, http.StatusUnprocessableEntity, reason)
		return
	}
	rec := &supportRecord{At: now.UTC(), Operator: op, Name: res.Name, Hours: in.Hours, Bytes: len(res.Zip), SHA256: res.SHA256}
	s.supportMu.Lock()
	s.supportLast = rec
	s.supportMu.Unlock()
	// The trail line is written before the bytes leave: a download nobody can account for does not exist.
	s.audit("support.bundle", op, "ok", fmt.Sprintf("name=%s hours=%d bytes=%d sha256=%s", res.Name, in.Hours, len(res.Zip), res.SHA256))
	h := w.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("Content-Disposition", `attachment; filename="`+res.Name+`"`)
	h.Set("Content-Length", strconv.Itoa(len(res.Zip)))
	h.Set("X-Possessio-Package-SHA256", res.SHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.Zip) // cliente que caiu pede de novo; a linha da trilha já registra a geração
}

// supportDocs are the console's own views that help support: the sources it
// reads and the sensors' state. Bounded: a large sensor state is left out.
func (s *Server) supportDocs(now time.Time) map[string]any {
	docs := map[string]any{}
	if s.cfg.Source != nil {
		docs["estado/fonte-coletor.json"] = s.cfg.Source.Status()
	}
	if s.cfg.Store != nil {
		snap := s.cfg.Store.Snapshot(now, s.cfg.Heartbeat)
		if b, err := json.Marshal(snap); err == nil && len(b) <= support.PerJSON {
			docs["estado/sensores.json"] = snap
		} else {
			docs["estado/sensores.json"] = map[string]any{"left_out": "sensor state larger than the document limit", "hosts": len(snap.Hosts)}
		}
	}
	if s.cfg.Traffic != nil {
		g, wv := s.cfg.Traffic.Snapshot(now)
		docs["estado/painel-trafego.json"] = map[string]any{"gate": g, "waf": wv}
	}
	return docs
}
