// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/console/learnprofile"
)

// The learned profile screen (sensor-learn.md §6, S-0051): the console
// keeps what the tracers reported, checks readiness, builds the profile and
// gives the administrator a file and a command. It never writes to the server
// (S-0051).

const (
	learnStateFile = "learn-state.json"
	decisionsFile  = "profile-decisions.json"
	maxShownItems  = 2000
	maxReason      = 256
)

var decMu sync.Mutex

func (s *Server) learn() *learnprofile.Store {
	if s.cfg.Store == nil {
		return nil
	}
	return s.cfg.Store.Learn()
}

func (s *Server) loadDecisions() learnprofile.Decisions {
	decMu.Lock()
	defer decMu.Unlock()
	d := learnprofile.Decisions{}
	b, err := s.readDecisions()
	if err == nil {
		if learnprofile.Decode(b, &d, true) != nil { // arquivo ilegível: nenhuma decisão, a prontidão fica em falta
			d = learnprofile.Decisions{}
		}
	}
	return d
}

// readDecisions lê o arquivo de decisões dentro do diretório de estado da console, sem sair dele.
func (s *Server) readDecisions() ([]byte, error) {
	root, err := os.OpenRoot(filepath.Clean(s.cfg.StateDir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(decisionsFile)
}

func (s *Server) saveDecision(k string, d learnprofile.Decision) error {
	decMu.Lock()
	defer decMu.Unlock()
	all := learnprofile.Decisions{}
	p := filepath.Join(s.cfg.StateDir, decisionsFile)
	if b, err := s.readDecisions(); err == nil {
		if err := learnprofile.Decode(b, &all, true); err != nil {
			return err
		}
	}
	all[k] = d
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		_ = os.Remove(tmp) // limpeza; o erro que importa é o da escrita
		return err
	}
	return os.Rename(tmp, p)
}

// SaveLearn writes what the tracers reported, so a learning window longer
// than the collector's log survives a console restart (BK-AP29).
func (s *Server) SaveLearn() error {
	if l := s.learn(); l != nil {
		return l.Save(filepath.Join(s.cfg.StateDir, learnStateFile))
	}
	return nil
}

func (s *Server) loadLearn() error {
	if l := s.learn(); l != nil {
		return l.Load(filepath.Join(s.cfg.StateDir, learnStateFile))
	}
	return nil
}

// decodeStrict reads a request body within the console's limit (maxBody) with the strict parser
// and refuses members the request does not declare.
func decodeStrict(r *http.Request, v interface{}) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(b) > maxBody {
		return false
	}
	return learnprofile.Decode(b, v, true) == nil
}

func (s *Server) learnPolicy() learnprofile.Policy {
	return learnprofile.Policy{WindowDays: s.cfg.LearnWindowDays, QuietDays: s.cfg.LearnQuietDays}
}

func (s *Server) profileList(w http.ResponseWriter, _ *http.Request, _ string) {
	l := s.learn()
	if l == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"configured": false})
		return
	}
	now := s.cfg.Now()
	dec := s.loadDecisions()
	type row struct {
		learnprofile.Summary
		Ready bool `json:"ready"`
	}
	rows := []row{}
	for _, sm := range l.List() {
		ready := false
		if sub := l.Get(sm.Tracer, sm.Name); sub != nil {
			ready = learnprofile.Evaluate(sub, dec, s.learnPolicy(), now).Readiness.Ready
		}
		rows = append(rows, row{Summary: sm, Ready: ready})
	}
	p := s.learnPolicy()
	writeJSON(w, http.StatusOK, map[string]interface{}{"configured": true, "subjects": rows, "now": now.UTC().Format(time.RFC3339),
		"window_days": orDefault(p.WindowDays, 35), "quiet_days": orDefault(p.QuietDays, 14)})
}

func orDefault(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}

func (s *Server) subjectOf(w http.ResponseWriter, tracer, name string) *learnprofile.Subject {
	l := s.learn()
	if l == nil {
		fail(w, http.StatusConflict, "not_configured")
		return nil
	}
	sub := l.Get(tracer, name)
	if sub == nil {
		fail(w, http.StatusNotFound, "subject")
	}
	return sub
}

func (s *Server) profileSubject(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	sub := s.subjectOf(w, q.Get("tracer"), q.Get("name"))
	if sub == nil {
		return
	}
	res := learnprofile.Evaluate(sub, s.loadDecisions(), s.learnPolicy(), s.cfg.Now())
	items := make([]*learnprofile.Item, 0, len(sub.Items))
	for _, it := range sub.Items {
		items = append(items, it)
	}
	sort.Slice(items, func(i, j int) bool {
		if (items[i].Flag != "") != (items[j].Flag != "") {
			return items[i].Flag != ""
		}
		if items[i].Cat != items[j].Cat {
			return items[i].Cat < items[j].Cat
		}
		return items[i].Key < items[j].Key
	})
	if len(items) > maxShownItems {
		items = items[:maxShownItems]
	}
	total := len(sub.Items)
	sub.Items = nil
	writeJSON(w, http.StatusOK, map[string]interface{}{"subject": sub, "items": items, "total_items": total,
		"result": res, "now": s.cfg.Now().UTC().Format(time.RFC3339)})
}

func cleanReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > maxReason {
		s = s[:maxReason]
	}
	return s
}

// profileDecide records a person's decision on a flagged item (BK-AP23).
func (s *Server) profileDecide(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	var in struct {
		Tracer  string `json:"tracer"`
		Name    string `json:"name"`
		Cat     string `json:"cat"`
		Key     string `json:"key"`
		Include bool   `json:"include"`
		Reason  string `json:"reason"`
	}
	if !decodeStrict(r, &in) || cleanReason(in.Reason) == "" {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	sub := s.subjectOf(w, in.Tracer, in.Name)
	if sub == nil {
		return
	}
	if !learnprofile.Decidable(sub, in.Cat, in.Key) {
		fail(w, http.StatusNotFound, "item")
		return
	}
	d := learnprofile.Decision{Include: in.Include, Reason: cleanReason(in.Reason), By: op, At: s.cfg.Now().UTC()}
	if err := s.saveDecision(learnprofile.DecisionKey(in.Tracer, in.Name, in.Cat, in.Key), d); err != nil {
		s.audit("profile_decide", op, "error", "store")
		fail(w, http.StatusInternalServerError, "store")
		return
	}
	verb := "deny"
	if in.Include {
		verb = "include"
	}
	s.audit("profile_decide", op, "ok", in.Tracer+"/"+in.Name+" "+verb+" "+in.Cat+" "+in.Key)
	writeJSON(w, http.StatusOK, map[string]interface{}{"decided": true})
}

// profileCommand gives the command for the profile the administrator saw
// (same sha256). Before readiness it needs early with a reason, audited
// (BK-AP19, BK-AP30).
func (s *Server) profileCommand(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	var in struct {
		Tracer string `json:"tracer"`
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
		Early  bool   `json:"early"`
		Reason string `json:"reason"`
	}
	if !decodeStrict(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	sub := s.subjectOf(w, in.Tracer, in.Name)
	if sub == nil {
		return
	}
	res := learnprofile.Evaluate(sub, s.loadDecisions(), s.learnPolicy(), s.cfg.Now())
	switch {
	case res.Profile == "":
		fail(w, http.StatusConflict, "no_profile")
		return
	case in.SHA256 != res.SHA256:
		fail(w, http.StatusConflict, "profile_changed") // the profile on screen is not the one built now
		return
	case !res.Readiness.Ready && !in.Early:
		fail(w, http.StatusConflict, "not_ready")
		return
	case !res.Readiness.Ready && cleanReason(in.Reason) == "":
		fail(w, http.StatusBadRequest, "reason_required")
		return
	}
	event, detail := "profile_command", in.Tracer+"/"+in.Name+" "+res.SHA256
	if !res.Readiness.Ready {
		event, detail = "profile_command_early", detail+" "+cleanReason(in.Reason)
	}
	s.audit(event, op, "ok", detail)
	writeJSON(w, http.StatusOK, map[string]interface{}{"command": learnprofile.Command(sub, res.SHA256, s.cfg.TracerConfig),
		"sha256": res.SHA256, "file": "possessio." + sub.Name, "early": !res.Readiness.Ready})
}

// profileFile serves the profile text for download, only for the hash the
// administrator saw.
func (s *Server) profileFile(w http.ResponseWriter, r *http.Request, op string) {
	q := r.URL.Query()
	sub := s.subjectOf(w, q.Get("tracer"), q.Get("name"))
	if sub == nil {
		return
	}
	res := learnprofile.Evaluate(sub, s.loadDecisions(), s.learnPolicy(), s.cfg.Now())
	if res.Profile == "" || q.Get("sha256") != res.SHA256 {
		fail(w, http.StatusConflict, "profile_changed")
		return
	}
	s.audit("profile_download", op, "ok", sub.Tracer+"/"+sub.Name+" "+res.SHA256)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "possessio." + sub.Name}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(res.Profile)) // resposta HTTP; falha de escrita é do cliente
}
