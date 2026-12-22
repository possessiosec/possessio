// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bufio"
	"bytes"

	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"

	edgecsp "possessiosec.com/possessio/go/csp"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Browser-side protection (S-0054, BK-CP61): the console reads the possessio-csp policy store and event log,
// read-only, and shows the version in force and its history, the routes and their modes, the violations reported
// by browsers, the scripts the edge refused or saw changed, and the candidate learned from the pages. It never
// approves nor rolls back: that runs on the edge machine (possessio-csp approve | rollback).

const cspTailBytes = 8 << 20

// readTail returns the last max bytes of a file, from the first whole line.
func readTail(path string, max int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) // arquivo do operador (flag), só leitura
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	off := int64(0)
	if st.Size() > max {
		off = st.Size() - max
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	if err != nil {
		return nil, err
	}
	if off > 0 {
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	return b, nil
}

type cspRoute struct {
	App        string   `json:"app"`
	Hosts      []string `json:"hosts"`
	Prefix     string   `json:"prefix"`
	Enforce    string   `json:"enforce,omitempty"`
	ReportOnly string   `json:"reportOnly,omitempty"`
	Learn      bool     `json:"learn"`
	Scripts    string   `json:"scripts"`
	Approved   int      `json:"approved"`
	Unsafe     string   `json:"unsafeAccepted,omitempty"`
}

type cspViolation struct {
	App         string `json:"app"`
	Route       string `json:"route"`
	Directive   string `json:"directive"`
	Blocked     string `json:"blocked"`
	Document    string `json:"document"`
	Disposition string `json:"disposition"`
	Count       int    `json:"count"`
	Last        string `json:"last"`
}

func (s *Server) cspView(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if s.cfg.CSPDir == "" && s.cfg.CSPEvents == "" && s.cfg.CSPState == "" {
		writeJSON(w, http.StatusOK, map[string]interface{}{"configured": false})
		return
	}
	out := map[string]interface{}{"configured": true}
	if s.cfg.CSPDir != "" {
		store := edgecsp.Store{Dir: s.cfg.CSPDir}
		if h, err := store.History(); err != nil {
			out["historyError"] = err.Error()
		} else {
			if len(h) > 20 {
				h = h[len(h)-20:]
			}
			out["history"] = h
		}
		p, err := store.Current()
		if err != nil {
			out["policyError"] = err.Error()
		} else {
			out["version"] = p.Version
			routes := []cspRoute{}
			for _, a := range p.Apps {
				for _, rt := range a.Routes {
					routes = append(routes, cspRoute{App: a.ID, Hosts: a.Hosts, Prefix: rt.Prefix, Enforce: rt.Enforce,
						ReportOnly: rt.ReportOnly, Learn: rt.Learn, Scripts: string(rt.Scripts.Mode),
						Approved: len(rt.Scripts.Approved), Unsafe: rt.UnsafeAccepted})
				}
			}
			out["routes"] = routes
			if s.cfg.EdgeConfig != "" {
				// Without the service the edge lets each application through or answers 503 as start.sh last decided;
				// an automatic version since then may ask otherwise (BK-CP73).
				if raw, err := readCapped(s.cfg.EdgeConfig, 4<<20); err == nil {
					st := edgecsp.ReadEdge(string(raw))
					diff := p.EdgeDiff(st)
					if diff == nil {
						diff = []string{}
					}
					out["edge"] = map[string]interface{}{"mode": st.Mode, "hosts": st.Hosts, "differs": diff,
						"fix": "sudo /opt/possessio/current/deploy/container/csp.sh edge"}
				}
			}
		}
	}
	if s.cfg.CSPState != "" {
		// What possessio-csp auto decided last round: routes waiting, promoted or blocked, attack, subscription.
		raw, err := readTail(filepath.Join(s.cfg.CSPState, "auto-status.json"), 1<<20)
		var st map[string]interface{}
		if err != nil {
			out["autoError"] = err.Error()
		} else if st, err = jsonstrict.ParseObject(string(raw)); err != nil {
			out["autoError"] = "auto-status.json is not JSON"
		} else {
			out["auto"] = st
		}
	}
	if s.cfg.CSPEvents != "" {
		raw, err := readTail(s.cfg.CSPEvents, cspTailBytes)
		if err != nil {
			out["eventsError"] = err.Error()
		} else {
			s.cspEvents(raw, out)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) cspEvents(raw []byte, out map[string]interface{}) {
	viol := map[string]*cspViolation{}
	var scripts, alarms []edgecsp.Event
	dropped, total := 0, 0
	learner := edgecsp.NewLearner()
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		e, err := edgecsp.DecodeEvent(sc.Bytes())
		if err != nil {
			continue
		}
		learner.Add(e)
		switch e.Event {
		case "csp.violation", "csp.violation.repeat":
			if e.Violation == nil {
				continue
			}
			n := e.Count
			if n == 0 {
				n = 1
			}
			total += n
			v := e.Violation
			k := edgecsp.Key(e.App, e.Route, *v)
			cur := viol[k]
			if cur == nil {
				cur = &cspViolation{App: e.App, Route: e.Route, Directive: v.Directive, Blocked: v.Blocked, Document: v.Document, Disposition: v.Disposition}
				viol[k] = cur
			}
			cur.Count += n
			cur.Last = e.Time.UTC().Format("2006-01-02T15:04:05Z")
		case "script.changed", "script.unlisted", "script.unverifiable":
			scripts = append(scripts, e)
		case "csp.report.dropped":
			n := e.Count
			if n == 0 {
				n = 1
			}
			dropped += n
		case "csp.policy.alarm":
			alarms = append(alarms, e)
		}
	}
	list := make([]*cspViolation, 0, len(viol))
	for _, v := range viol {
		list = append(list, v)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Count > list[j].Count })
	if len(list) > 50 {
		list = list[:50]
	}
	refused := 0
	for _, e := range scripts {
		if e.Refused {
			refused++
		}
	}
	if len(scripts) > 50 {
		scripts = scripts[len(scripts)-50:]
	}
	if len(alarms) > 10 {
		alarms = alarms[len(alarms)-10:]
	}
	out["violations"] = list
	out["violationsTotal"] = total
	out["scripts"] = scripts
	out["scriptsRefused"] = refused
	out["dropped"] = dropped
	out["alarms"] = alarms
	out["candidates"] = learner.Candidates()
}
