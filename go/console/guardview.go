// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"net/http"
	"sort"

	"possessiosec.com/possessio/go/console/traffic"
	"possessiosec.com/possessio/go/guard"
)

// Contracts per application (BK-CO48): the signed file the gate reads, checked
// here with the gate's own code, whether the gate says it loaded that file,
// and what each contract found in the decision log. The console holds only the
// public key and mounts the folder read-only: a change is prepared here and
// signed on the server by guard.sh, which has the key.
const (
	guardCommand     = "sudo /opt/possessio/current/deploy/container/guard.sh "
	guardPreviewPath = "/api/guard/preview"
	maxContractBody  = 512 << 10
)

type guardRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Mode   string `json:"mode"`
}

type guardFinding struct {
	Type  string `json:"type"`
	Field string `json:"field,omitempty"`
	Count int    `json:"count"`
}

type guardApp struct {
	Name        string         `json:"name"`
	Contract    bool           `json:"contract"`
	InApps      bool           `json:"in_apps"` // false: a contract for a name that is not in apps.env never sees a request
	Mode        string         `json:"mode,omitempty"`
	GateMode    string         `json:"gate_mode,omitempty"`
	Release     string         `json:"release,omitempty"`
	Complete    bool           `json:"complete"`
	Routes      []guardRoute   `json:"routes"`
	Requests    int            `json:"requests"`
	WouldRefuse int            `json:"would_refuse"`
	Refused     int            `json:"refused"`
	Failed      int            `json:"failed"`
	Findings    []guardFinding `json:"findings"`
}

func (s *Server) guardView(w http.ResponseWriter, _ *http.Request, op string) {
	out := map[string]any{"configured": s.cfg.GuardDir != "", "admin": s.ops.roleOf(op) == RoleAdmin, "log": s.cfg.Traffic != nil}
	if s.cfg.GuardDir == "" {
		writeJSON(w, http.StatusOK, out)
		return
	}
	file, err := guard.ReadLocal(s.cfg.GuardDir)
	out["file"] = "ok"
	if err != nil {
		out["file"] = guard.LocalReason(err)
	}
	var view traffic.GateView
	if s.cfg.Traffic != nil {
		view, _ = s.cfg.Traffic.Snapshot(s.cfg.Now())
	}
	if view.GuardFile != nil {
		out["loaded"] = view.GuardFile
	}
	if view.GuardAlarm != nil {
		out["alarm"] = view.GuardAlarm
	}
	if file != nil {
		out["sequence"], out["digest"] = file.Sequence, file.Digest
		out["in_force"] = view.GuardFile != nil && view.GuardFile.Digest == file.Digest
	}
	list, err := s.currentApps()
	out["apps_readable"] = err == nil
	out["apps"] = guardApps(file, list, view)
	writeJSON(w, http.StatusOK, out)
}

// guardApps joins the applications of apps.env with the ones of the file.
func guardApps(file *guard.LocalFile, list []App, view traffic.GateView) []guardApp {
	rows := []guardApp{}
	seen := map[string]bool{}
	add := func(name string) *guardApp {
		seen[name] = true
		a := guardApp{Name: name, Routes: []guardRoute{}, Findings: []guardFinding{}}
		if c := view.Contracts[name]; c != nil {
			a.Requests, a.WouldRefuse, a.Refused, a.Failed = c.Requests, c.WouldRefuse, c.Refused, c.Failed
			for k, n := range c.Findings {
				a.Findings = append(a.Findings, guardFinding{k.Type, k.Field, n})
			}
			sort.Slice(a.Findings, func(i, j int) bool {
				x, y := a.Findings[i], a.Findings[j]
				return x.Count > y.Count || x.Count == y.Count && x.Type+x.Field < y.Type+y.Field
			})
			a.Findings = a.Findings[:min(len(a.Findings), 20)]
		}
		if x := file.App(name); x != nil {
			a.Contract, a.Mode, a.Release, a.Complete = true, x.Mode.String(), x.Contracts.Release, x.Contracts.Complete
			for _, r := range x.Contracts.Routes {
				a.Routes = append(a.Routes, guardRoute{r.Method, r.Path, min(r.Mode, x.Mode).String()})
			}
		}
		rows = append(rows, a)
		return &rows[len(rows)-1]
	}
	for _, x := range list {
		a := add(x.Name)
		a.InApps, a.GateMode = true, x.Mode
	}
	if file != nil {
		for _, x := range file.Apps {
			if !seen[x.Name] {
				add(x.Name)
			}
		}
	}
	return rows
}

// guardPreview checks a contract, or prepares a change of mode, and answers
// with the command to run on the server and the one that undoes it.
func (s *Server) guardPreview(w http.ResponseWriter, r *http.Request, op string) {
	var in struct {
		Action   string `json:"action"` // apply, enforce, monitor or remove
		App      string `json:"app"`
		Contract string `json:"contract"`
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if !decode(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		s.audit("guard_prepared", op, "refused", "not_admin")
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	if s.cfg.GuardDir == "" {
		fail(w, http.StatusConflict, "off")
		return
	}
	file, err := guard.ReadLocal(s.cfg.GuardDir)
	if err != nil && guard.LocalReason(err) != "absent" { // guard.sh would refuse to build on it
		fail(w, http.StatusConflict, "file")
		return
	}
	out := map[string]any{"rollback": guardCommand + "undo"}
	switch in.Action {
	case "apply":
		apps, err := s.currentApps()
		if err != nil {
			fail(w, http.StatusConflict, "apps_file")
			return
		}
		c, err := guard.CompileContracts([]byte(in.Contract))
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "contract", "detail": err.Error()[:min(len(err.Error()), 600)]})
			return
		}
		known := false
		for _, a := range apps {
			known = known || a.Name == c.Application
		}
		if !known { // the name goes into a file name and a command: only one that is in apps.env
			fail(w, http.StatusUnprocessableEntity, "application")
			return
		}
		in.App = c.Application
		name := c.Application + ".guard.json"
		out["app"], out["release"], out["complete"], out["routes"], out["name"] = c.Application, c.Release, c.Complete, len(c.Routes), name
		out["command"] = guardCommand + "apply " + name
		if old := file.App(c.Application); old != nil {
			out["wider"] = guard.DiffReasons(old.Contracts, c)
			out["leaves_enforce"] = old.Mode == guard.Enforce
		}
	case "enforce", "monitor", "remove":
		if file.App(in.App) == nil { // same reason: only a name that is in the signed file
			fail(w, http.StatusNotFound, "not_found")
			return
		}
		verb := map[string]string{"enforce": "promote ", "monitor": "demote ", "remove": "remove "}[in.Action]
		out["app"], out["command"] = in.App, guardCommand+verb+in.App
	default:
		fail(w, http.StatusBadRequest, "action")
		return
	}
	s.audit("guard_prepared", op, "ok", in.App+" "+in.Action)
	writeJSON(w, http.StatusOK, out)
}
