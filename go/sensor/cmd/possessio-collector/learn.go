// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import "encoding/json"

// Limits of what a learn_* line carries to the console (BK-AP24): the
// console refuses lines over 64 KiB, so a page of items is capped here too.
const (
	maxLearnItems    = 100
	maxLearnSubjects = 8
	maxLearnRoutines = 100
	maxLearnKey      = 256 // a path longer than the general cap still has to be exact in a profile
)

func cappedKey(s string) string {
	if len(s) > maxLearnKey {
		return s[:maxLearnKey]
	}
	return s
}

type learnItem struct {
	Cat    string `json:"cat"`
	Key    string `json:"key"`
	Access string `json:"access,omitempty"`
	Source string `json:"source"`
	Flag   string `json:"flag,omitempty"`
	First  int64  `json:"first"`
	Last   int64  `json:"last"`
	Count  int    `json:"count"`
}

type learnPayload struct {
	Subject string      `json:"subject"`
	Items   []learnItem `json:"items"`
	Dropped int         `json:"dropped"`
	Alert   *struct {
		Subject string `json:"subject"`
		Kind    string `json:"kind"`
		Exe     string `json:"exe"`
		Argv    string `json:"argv"`
		Parent  string `json:"parent"`
		Path    string `json:"path"`
		Source  string `json:"source"`
		Mode    string `json:"mode"`
		At      int64  `json:"at"`
	} `json:"alert"`
	Host     string `json:"host"`
	Subjects []struct {
		Name     string `json:"name"`
		Exe      string `json:"exe"`
		UID      int    `json:"uid"`
		State    string `json:"state"`
		Procs    int    `json:"procs"`
		Label    string `json:"label"`
		OtherUID int    `json:"other_uid_procs"`
	} `json:"subjects"`
	Levels   map[string]string `json:"levels"`
	Routines []struct {
		Subject  string `json:"subject"`
		Source   string `json:"source"`
		Schedule string `json:"schedule"`
		Command  string `json:"command"`
	} `json:"routines"`
	SHA256 string `json:"sha256"`
	Result string `json:"result"`
	Reason string `json:"reason"`
	By     string `json:"by"`
}

// learnOut re-encodes the learn payload with every string capped and every
// list bounded; it returns the alarm the event raises, if any.
func learnOut(event string, raw json.RawMessage) (map[string]interface{}, string) {
	var p learnPayload
	if len(raw) == 0 || json.Unmarshal(raw, &p) != nil {
		return nil, ""
	}
	out := map[string]interface{}{}
	alarm := ""
	switch event {
	case "learn_obs":
		items := []map[string]interface{}{}
		for i, it := range p.Items {
			if i >= maxLearnItems {
				break
			}
			items = append(items, map[string]interface{}{"cat": capped(it.Cat), "key": cappedKey(it.Key), "access": capped(it.Access),
				"source": capped(it.Source), "flag": capped(it.Flag), "first": it.First, "last": it.Last, "count": it.Count})
		}
		out["subject"], out["items"], out["dropped"] = capped(p.Subject), items, p.Dropped
		if p.Dropped > 0 {
			alarm = "learn.dropped"
		}
	case "learn_alert":
		if p.Alert == nil {
			return nil, ""
		}
		a := p.Alert
		out["alert"] = map[string]interface{}{"subject": capped(a.Subject), "kind": capped(a.Kind), "exe": cappedKey(a.Exe),
			"argv": cappedKey(a.Argv), "parent": capped(a.Parent), "path": cappedKey(a.Path), "source": capped(a.Source), "mode": capped(a.Mode), "at": a.At}
		alarm = "learn." + capped(a.Kind) // shell_exec and the others: an alarm already while learning (BK-AP20)
	case "learn_status":
		ss := []map[string]interface{}{}
		for i, s := range p.Subjects {
			if i >= maxLearnSubjects {
				break
			}
			ss = append(ss, map[string]interface{}{"name": capped(s.Name), "exe": capped(s.Exe), "uid": s.UID, "state": capped(s.State),
				"procs": s.Procs, "label": capped(s.Label), "other_uid_procs": s.OtherUID})
		}
		lv := map[string]string{}
		for k, v := range p.Levels {
			if len(lv) >= 8 {
				break
			}
			lv[capped(k)] = capped(v)
			if v == "unreadable" || v == "silent_1h" || v == "lsm_disabled" {
				alarm = "learn.level_lost" // BK-AP07
			}
		}
		out["host"], out["subjects"], out["levels"] = capped(p.Host), ss, lv
		if p.Routines != nil {
			rs := []map[string]string{}
			for i, r := range p.Routines {
				if i >= maxLearnRoutines {
					break
				}
				rs = append(rs, map[string]string{"subject": capped(r.Subject), "source": capped(r.Source), "schedule": capped(r.Schedule), "command": cappedKey(r.Command)})
			}
			out["routines"] = rs
		}
	case "learn_enforce":
		out["subject"], out["sha256"], out["result"], out["reason"], out["by"] = capped(p.Subject), capped(p.SHA256), capped(p.Result), capped(p.Reason), capped(p.By)
		if p.Result != "applied" {
			alarm = "learn.enforce_" + capped(p.Result)
		}
	default:
		return nil, ""
	}
	return out, alarm
}
