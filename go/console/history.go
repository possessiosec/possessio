// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/jsonstrict"
)

// History screen (S-0043, BK-DH20): the device timeline read from the
// possessio-history trail directory, read-only, with the chain and
// checkpoints verified against the history's public key. Only pseudonyms
// reach the page. Freezing is a request file in requests/ that the running
// possessio-history turns into a signed evidence package; only admins ask.

// historyWitness is the console's own copy of the last checkpoint it read (BK-DH24), in its state directory.
const historyWitness = "history-witness.json"

var checkpointKeyRe = regexp.MustCompile(`"type":"audit\.checkpoint".*"key":"([A-Za-z0-9._-]{1,64})"`)

type historyCache struct {
	mu      sync.Mutex
	at      time.Time
	stamp   string
	entries []history.Entry
	rep     map[string]interface{}
	err     string
}

var histCache historyCache

// historyRead reads and verifies the trail; the result is reused while the
// segment files do not change (5 seconds at most).
func (s *Server) historyRead() ([]history.Entry, map[string]interface{}, string) {
	dir := filepath.Join(s.cfg.HistoryDir, "trail")
	segs, _ := filepath.Glob(filepath.Join(dir, history.TrailID+"-*.log"))
	var stamp strings.Builder
	for _, p := range segs {
		if st, err := os.Stat(p); err == nil {
			stamp.WriteString(p + st.ModTime().String() + "|")
		}
	}
	histCache.mu.Lock()
	defer histCache.mu.Unlock()
	now := s.cfg.Now()
	if histCache.stamp == stamp.String() && now.Sub(histCache.at) < 5*time.Second && histCache.rep != nil {
		return histCache.entries, histCache.rep, histCache.err
	}
	histCache.entries, histCache.rep = nil, nil // the old copy goes before the new one is read: the console has little memory
	keys := audit.Keys{}
	var entries []history.Entry
	for _, p := range segs { // one segment at a time; one that is gone (retention) or unreadable fails in ReadTrail
		b, _ := os.ReadFile(filepath.Clean(p)) // trail segment found by the glob above
		for _, m := range checkpointKeyRe.FindAllSubmatch(b, -1) {
			keys[string(m[1])] = s.cfg.HistoryPub // every checkpoint has to verify with the pinned key
		}
	}
	lines, rep, err := history.ReadTrail(dir, keys)
	if err == nil && s.cfg.StateDir != "" { // BK-DH24: a testemunha fica na pasta da console, fora do alcance da história
		if werr := history.Witness(filepath.Join(s.cfg.StateDir, historyWitness), lines, &rep, s.cfg.HistoryPub); werr != nil {
			s.audit("history_witness", "", "write_failed", werr.Error())
		}
	}
	out := map[string]interface{}{"lines": rep.Lines, "checkpoints": rep.Checkpoints, "broken_at": rep.BrokenAt, "error": rep.Err,
		"starts_after_retention": rep.StartsAfterRetention}
	fail := ""
	switch {
	case err != nil:
		fail = "unreadable"
		out["broken_at"], out["error"] = -1, "unreadable"
	case rep.BrokenAt != 0:
		fail = "trail_broken"
	default:
		cut := now.Add(-history.RetentionMax)
		var drops, dropped int
		last := ""
		for i, l := range lines {
			if e, err := history.EntryFromLine(l); err == nil && e.At.After(cut) {
				entries = append(entries, e)
			} else if n, at := capacityDrop(l); n > 0 {
				drops, dropped, last = drops+1, dropped+n, at
			}
			lines[i] = "" // the segment's text is released as its lines are parsed
		}
		out["capacity_drops"], out["capacity_segments"], out["capacity_last"] = drops, dropped, last
	}
	histCache.at, histCache.stamp, histCache.entries, histCache.rep, histCache.err = now, stamp.String(), entries, out, fail
	return entries, out, fail
}

// capacityDrop reads an audit.retention line written because the trail hit
// max_disk_bytes (cause=capacity): segments removed before their time, which
// otherwise only reach the SIEM as history.capacity. Time retention and any
// other line give 0. Only lines already verified by ReadTrail reach here.
func capacityDrop(l string) (int, string) {
	if !strings.Contains(l, `"type":"audit.retention"`) {
		return 0, ""
	}
	m, err := jsonstrict.ParseObject(l)
	if err != nil || m["type"] != "audit.retention" || m["cause"] != "capacity" {
		return 0, ""
	}
	removed, _ := m["removed"].(string)
	at, _ := m["ts"].(string)
	return strings.Count(removed, ",") + 1, at
}

func entryJSON(e history.Entry) map[string]interface{} {
	m := e.Map()
	m["seq"] = e.Seq
	m["triggers"] = e.Triggers()
	return m
}

func (s *Server) historyView(w http.ResponseWriter, r *http.Request, _ string) {
	if s.cfg.HistoryDir == "" || s.cfg.HistoryPub == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"configured": false})
		return
	}
	q := r.URL.Query()
	subject := q.Get("subject")
	if subject == "" {
		subject = q.Get("session")
	}
	if subject != "" && !history.IsPseudonym(subject) {
		fail(w, http.StatusBadRequest, "pseudonym_required")
		return
	}
	entries, rep, bad := s.historyRead()
	out := map[string]interface{}{"configured": true, "now": s.cfg.Now().UTC().Format(time.RFC3339)}
	for _, k := range []string{"capacity_drops", "capacity_segments", "capacity_last"} {
		if v, ok := rep[k]; ok {
			out[k] = v
		}
	}
	if bad != "" {
		out["error"] = bad
		writeJSON(w, http.StatusOK, out)
		return
	}
	if subject != "" {
		list := []map[string]interface{}{}
		for _, e := range entries {
			for _, x := range e.Subjects() {
				if x == subject {
					list = append(list, entryJSON(e))
					break
				}
			}
			if len(list) >= history.MaxTimeline {
				break
			}
		}
		out["subject"], out["entries"] = subject, list
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["subjects"] = history.SubjectsOf(entries, 200)
	out["recent"] = history.RecentSubjectsOf(entries, 50) // while the WAF only observes there is no alert to open a timeline from
	out["entries"] = len(entries)
	if h, err := history.OpenHolds(filepath.Join(s.cfg.HistoryDir, "holds")); err == nil {
		if list, err := h.Latest(200); err == nil {
			out["holds"] = list
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) historyVerify(w http.ResponseWriter, _ *http.Request, _ string) {
	if s.cfg.HistoryDir == "" || s.cfg.HistoryPub == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"configured": false})
		return
	}
	_, rep, _ := s.historyRead()
	rep["configured"] = true
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) historyFreeze(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	if s.cfg.HistoryDir == "" {
		fail(w, http.StatusConflict, "not_configured")
		return
	}
	var in struct {
		Subject string `json:"subject"`
		Reason  string `json:"reason"`
	}
	if !decode(r, &in) || !history.IsPseudonym(in.Subject) || history.CleanReason(in.Reason) == "" {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	dir := s.cfg.HistoryRequests
	if dir == "" {
		dir = filepath.Join(s.cfg.HistoryDir, "requests")
	}
	if err := history.WriteRequest(dir, in.Subject, in.Reason, op); err != nil {
		s.audit("history_freeze", op, "error", "store")
		fail(w, http.StatusInternalServerError, "store")
		return
	}
	s.audit("history_freeze", op, "ok", in.Subject)
	writeJSON(w, http.StatusOK, map[string]interface{}{"requested": true})
}
