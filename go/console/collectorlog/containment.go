// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package collectorlog

import (
	"encoding/json"
	"sort"
	"time"
)

// Containment is what a host's fence (outbound lock) and healer reported
// (host-containment.md BK-N250). Each part stays empty until its component
// says something; an empty part is "not reported", never "off".
type Containment struct {
	Egress    string    `json:"egress,omitempty"` // a Fence state, as for the ports
	EgressAt  time.Time `json:"egress_at"`
	Reason    string    `json:"reason,omitempty"` // of the last report
	Refusals  int       `json:"refusals"`
	Rollbacks int       `json:"rollbacks"`

	Phase     string    `json:"phase,omitempty"` // learning: collect or apply
	Dests     int       `json:"dests"`
	LearnedAt time.Time `json:"learned_at"`

	Blocked      []BlockedDest `json:"blocked"`
	BlockedTotal int           `json:"blocked_total"`

	Heal   string     `json:"heal,omitempty"` // frozen or watching
	HealAt time.Time  `json:"heal_at"`
	Acted  int        `json:"acted"` // files moved to quarantine or restored
	Files  []HealFile `json:"files"`

	blocked map[BlockedDest]*BlockedDest // key: the same value with Count and Last zero
}

// BlockedDest is one destination the outbound lock refused, summed.
type BlockedDest struct {
	Dst   string    `json:"dst"`
	Port  uint16    `json:"port"`
	Proto string    `json:"proto"`
	Kind  string    `json:"kind"`
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
}

// HealFile is one file the healer moved or restored, or would (simulate).
type HealFile struct {
	At        time.Time `json:"at"`
	Root      string    `json:"root"`
	Path      string    `json:"path"`
	Action    string    `json:"action"`
	Result    string    `json:"result"`
	Simulated bool      `json:"simulated"`
}

const (
	maxBlockedDests = 256
	maxHealFiles    = 50
)

type containLine struct {
	Capability  string `json:"capability"`
	EgressPhase string `json:"egress_phase"`
	EgressDests int    `json:"egress_dests"`
	Blocked     []struct {
		Kind  string `json:"kind"`
		Dst   string `json:"dst"`
		Port  uint16 `json:"port"`
		Proto string `json:"proto"`
		Count int    `json:"count"`
	} `json:"blocked"`
	HealResult string `json:"heal_result"`
	Frozen     *bool  `json:"frozen"`
	HealEvents []struct {
		Root   string `json:"root"`
		Path   string `json:"path"`
		Action string `json:"action"`
		Result string `json:"result"`
	} `json:"heal_events"`
}

// blockedNames reads would_block: the addresses of an inbound plan are
// strings, the connections of an outbound plan are objects.
type blockedNames []string

func (b *blockedNames) UnmarshalJSON(raw []byte) error {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return err
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		var s string
		if json.Unmarshal(it, &s) != nil {
			var o struct {
				Dst string `json:"dst"`
			}
			if err := json.Unmarshal(it, &o); err != nil {
				return err
			}
			s = o.Dst
		}
		out = append(out, s)
	}
	*b = out
	return nil
}

func contain(h *Host, l line, at time.Time) {
	c := h.Containment
	touch := func() {
		if c == nil {
			c = &Containment{blocked: map[BlockedDest]*BlockedDest{}}
			h.Containment = c
		}
	}
	switch l.Event {
	case "fence_command", "rolled_back", "cleared", "drift_reapplied":
		if l.Capability != "egress" {
			return
		}
		touch()
		c.Reason = capped(l.Reason)
		state := ""
		switch {
		case l.Event == "rolled_back":
			// The fence may have put the previous policy back; its report does not say which.
			c.Rollbacks++
			state = "rolled_back"
		case l.Event == "cleared":
			state = FenceNone
		case l.Event == "drift_reapplied":
			state = FenceInForce
		case l.FenceResult != "ok":
			c.Refusals++
			return
		case l.Action == "simulate":
			if c.Egress == "" || c.Egress == FenceNone {
				state = FencePlanned // a simulation over a policy in force does not change it
			}
		case l.Action == "apply":
			state = FenceAwaitingConfirm
		case l.Action == "confirm":
			state = FenceInForce
		case l.Action == "remove":
			state = FenceNone
		}
		if state != "" && state != c.Egress {
			c.Egress, c.EgressAt = state, at
		}
	case "egress_learned":
		if l.EgressPhase == "" {
			return
		}
		touch()
		c.Phase, c.Dests, c.LearnedAt = capped(l.EgressPhase), l.EgressDests, at
	case "egress_blocked":
		touch()
		for _, b := range l.Blocked {
			if b.Count < 1 || b.Dst == "" {
				continue
			}
			c.BlockedTotal += b.Count
			k := BlockedDest{Dst: capped(b.Dst), Port: b.Port, Proto: capped(b.Proto), Kind: capped(b.Kind)}
			d := c.blocked[k]
			if d == nil {
				if len(c.blocked) >= maxBlockedDests {
					continue // the total still counts it
				}
				n := k
				d = &n
				c.blocked[k] = d
			}
			d.Count, d.Last = d.Count+b.Count, at
		}
	case "heal_start", "heal_command", "heal_cycle", "heal_local_thaw":
		if l.Frozen == nil {
			return
		}
		touch()
		state := "watching"
		if *l.Frozen {
			state = "frozen"
		}
		if state != c.Heal {
			c.Heal, c.HealAt = state, at
		}
		for _, f := range l.HealEvents {
			sim := l.Action == "simulate"
			if !sim && f.Result == "done" {
				c.Acted++
			}
			c.Files = append(c.Files, HealFile{At: at, Root: capped(f.Root), Path: capped(f.Path), Action: capped(f.Action), Result: capped(f.Result), Simulated: sim})
		}
		if n := len(c.Files) - maxHealFiles; n > 0 {
			c.Files = append(c.Files[:0:0], c.Files[n:]...)
		}
	}
}

// view copies the state: most refused destinations and newest files first.
func (c *Containment) view() *Containment {
	if c == nil {
		return nil
	}
	v := *c
	v.blocked = nil
	v.Blocked = make([]BlockedDest, 0, len(c.blocked))
	for _, d := range c.blocked {
		v.Blocked = append(v.Blocked, *d)
	}
	sort.Slice(v.Blocked, func(i, j int) bool {
		a, b := v.Blocked[i], v.Blocked[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.Dst != b.Dst {
			return a.Dst < b.Dst
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Kind+a.Proto < b.Kind+b.Proto
	})
	v.Files = make([]HealFile, len(c.Files))
	for i, f := range c.Files {
		v.Files[len(c.Files)-1-i] = f
	}
	return &v
}
