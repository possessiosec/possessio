// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package shirudo

import (
	"bufio"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"possessio/sensor/internal/learn"
	"possessio/sensor/internal/strictjson"
)

// Learning (BK-SL04..BK-SL08) reads the Tetragon JSON export. The observation
// policies fire only on what the current profile would refuse, so the same
// events are both the would-be refusals counted for promotion and the new
// items for the profile: an empty profile in observation records every exec,
// write to the web root and outbound connection of the worker. Only events of
// the subject's own policies (by name) are read; anything else is skipped.

type sockArg struct {
	Family string `json:"family"`
	Saddr  string `json:"saddr"`
	Daddr  string `json:"daddr"`
	Sport  int    `json:"sport"`
	Dport  int    `json:"dport"`
}

type kArg struct {
	LinuxBinprm *struct {
		Path string `json:"path"`
	} `json:"linux_binprm_arg,omitempty"`
	File *struct {
		Path string `json:"path"`
	} `json:"file_arg,omitempty"`
	Sock     *sockArg `json:"sock_arg,omitempty"`
	Sockaddr *struct {
		Family string `json:"family"`
		Addr   string `json:"addr"`
		Port   int    `json:"port"`
	} `json:"sockaddr_arg,omitempty"`
	Int    *int64  `json:"int_arg,omitempty"`
	String *string `json:"string_arg,omitempty"`
}

type tProcess struct {
	Binary string `json:"binary"`
	PID    int    `json:"pid"`
}

type tKprobe struct {
	Process      tProcess `json:"process"`
	Parent       tProcess `json:"parent"`
	FunctionName string   `json:"function_name"`
	Args         []kArg   `json:"args"`
	Return       *kArg    `json:"return,omitempty"`
	Action       string   `json:"action"`
	PolicyName   string   `json:"policy_name"`
}

type tEvent struct {
	Kprobe *tKprobe `json:"process_kprobe,omitempty"`
	Time   string   `json:"time"`
}

// Event is one decoded event of a subject's policy.
type Event struct {
	Time   time.Time
	Policy string
	Reason string
	Mode   string
	Binary string // the process that made the call
	Parent string // its parent
	Item   string // the program, path, address, socket kind or module
	Peer   netip.Addr
	Port   int
	Action string
}

// maxLine bounds one export line; longer lines are skipped and counted.
const maxLine = 64 * 1024

// ReadEvents decodes the subject's events from a Tetragon export, from the
// time since onward. Lines that do not parse are counted, never guessed.
func ReadEvents(r io.Reader, subject string, since time.Time) (evs []Event, skipped int, err error) {
	pre := PolicyPrefix(subject)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	for sc.Scan() {
		line := sc.Bytes()
		if !strings.Contains(string(line), pre) {
			continue
		}
		var e tEvent
		if strictjson.Lenient(line, &e) != nil {
			skipped++
			continue
		}
		if e.Kprobe == nil { // an exec or exit whose arguments name a policy file
			continue
		}
		k := e.Kprobe
		if !strings.HasPrefix(k.PolicyName, pre) {
			continue
		}
		t, terr := time.Parse(time.RFC3339Nano, e.Time)
		if terr != nil {
			skipped++
			continue
		}
		if t.Before(since) {
			continue
		}
		rest := strings.TrimPrefix(k.PolicyName, pre)
		i := strings.LastIndex(rest, "-")
		if i <= 0 {
			skipped++
			continue
		}
		ev := Event{Time: t, Policy: k.PolicyName, Reason: rest[:i], Mode: rest[i+1:], Binary: k.Process.Binary, Parent: k.Parent.Binary, Action: k.Action}
		if !decode(k, &ev) {
			skipped++
			continue
		}
		evs = append(evs, ev)
	}
	if err := sc.Err(); err != nil && err != bufio.ErrTooLong {
		return evs, skipped, err
	}
	return evs, skipped, nil
}

func decode(k *tKprobe, ev *Event) bool {
	arg := func(i int) *kArg {
		if i < len(k.Args) {
			return &k.Args[i]
		}
		return nil
	}
	switch ev.Reason {
	case ReasonExec:
		if a := arg(0); a != nil && a.LinuxBinprm != nil {
			ev.Item = a.LinuxBinprm.Path
			return CheckPath(ev.Item) == nil
		}
	case ReasonWebWrite:
		if a := arg(0); a != nil && a.File != nil {
			ev.Item = a.File.Path
			return ev.Item != ""
		}
		// sys_openat (path at 1) and sys_renameat2 (new path at 3).
		for _, i := range []int{3, 1} {
			if a := arg(i); a != nil && a.String != nil && strings.HasPrefix(*a.String, "/") {
				ev.Item = *a.String
				return true
			}
		}
	case ReasonSocket:
		if len(k.Args) >= 3 && k.Args[0].Int != nil && k.Args[2].Int != nil {
			ev.Item = "family=" + strconv.FormatInt(*k.Args[0].Int, 10) + " protocol=" + strconv.FormatInt(*k.Args[2].Int, 10)
			return true
		}
	case ReasonModule:
		ev.Item = k.FunctionName
		if a := arg(0); a != nil && a.String != nil {
			ev.Item += " " + *a.String
		}
		return true
	case ReasonEgress:
		if a := arg(1); a != nil && a.Sockaddr != nil {
			p, err := netip.ParseAddr(a.Sockaddr.Addr)
			if err != nil {
				return false
			}
			ev.Peer, ev.Port, ev.Item = p.Unmap(), a.Sockaddr.Port, p.Unmap().String()
			return true
		}
		if a := arg(0); a != nil && a.Sock != nil {
			p, err := netip.ParseAddr(a.Sock.Daddr)
			if err != nil {
				return false
			}
			ev.Peer, ev.Port, ev.Item = p.Unmap(), a.Sock.Dport, p.Unmap().String()
			return true
		}
	case ReasonIngress:
		if k.Return != nil && k.Return.Sock != nil {
			// The accepted socket: its local end is the application, its remote end the peer.
			p, err := netip.ParseAddr(k.Return.Sock.Daddr)
			if err != nil {
				return false
			}
			ev.Peer, ev.Port, ev.Item = p.Unmap(), k.Return.Sock.Sport, p.Unmap().String()
			return true
		}
	}
	return false
}

// WouldBlock says whether an event is a would-be refusal of the profile:
// every event of the observation policies, except ingress, where only peers
// outside the lock count.
func WouldBlock(p *Profile, ev Event) bool {
	if ev.Reason == ReasonIngress {
		return p.Ingress != nil && WouldRefuse(p.Ingress, ev.Peer) && portLocked(p.Ingress, ev.Port)
	}
	return true
}

func portLocked(in *Ingress, port int) bool {
	for _, p := range in.Ports {
		if int(p) == port {
			return true
		}
	}
	return false
}

// LearnResult is what one learning pass changed.
type LearnResult struct {
	Added      []string
	NewFlagged []string
	WouldBlock int
	Last       time.Time // last would-be refusal
}

// Learn folds observation events into the profile (BK-SL04..BK-SL08):
// programs and private destinations enter the profile; shells,
// interpreters, download tools, public destinations, writes to the web root
// and sources outside the lock are flagged for a person and never enter by
// themselves. Socket and module events stay refusals of the class policy.
func Learn(p *Profile, evs []Event, now time.Time) LearnResult {
	var res LearnResult
	execs := map[string]bool{}
	for _, x := range p.Exec {
		execs[x] = true
	}
	for _, w := range p.Workers {
		execs[w] = true
	}
	egress := map[string]bool{}
	for _, e := range p.Egress {
		egress[e] = true
	}
	flagged := map[string]int{}
	for i, f := range p.Flagged {
		flagged[f.Kind+"\x00"+f.Item] = i
	}
	flag := func(kind, item, why string) {
		k := kind + "\x00" + item
		if i, ok := flagged[k]; ok {
			p.Flagged[i].Count++
			return
		}
		if len(p.Flagged) >= MaxFlagged {
			return
		}
		flagged[k] = len(p.Flagged)
		p.Flagged = append(p.Flagged, Flagged{Kind: kind, Item: item, Why: why, Count: 1})
		res.NewFlagged = append(res.NewFlagged, kind+" "+item+" ("+why+")")
	}
	seen := map[string]bool{}
	if p.Ingress != nil {
		for _, s := range p.Ingress.Seen {
			seen[s] = true
		}
	}
	for _, ev := range evs {
		if ev.Mode != ModeObserve {
			continue
		}
		if WouldBlock(p, ev) {
			res.WouldBlock++
			if ev.Time.After(res.Last) {
				res.Last = ev.Time
			}
		}
		switch ev.Reason {
		case ReasonExec:
			if execs[ev.Item] {
				continue
			}
			if c := learn.Classify(ev.Item); c != "" {
				flag("exec", ev.Item, c)
				continue
			}
			// A program a shell or interpreter runs (the caller, or its parent) is
			// that shell's payload, never the worker's own routine.
			if c := learn.Classify(ev.Binary); c != "" {
				flag("exec", ev.Item, "child_of_"+c)
				continue
			}
			if c := learn.Classify(ev.Parent); c != "" {
				flag("exec", ev.Item, "child_of_"+c)
				continue
			}
			if len(p.Exec) < MaxExec {
				execs[ev.Item] = true
				p.Exec = append(p.Exec, ev.Item)
				res.Added = append(res.Added, "exec "+ev.Item)
			}
		case ReasonWebWrite:
			flag("webwrite", ev.Item, "write_under_web_root")
		case ReasonSocket, ReasonModule:
			flag(ev.Reason, ev.Item, "class_policy")
		case ReasonEgress:
			if !ev.Peer.IsValid() {
				continue
			}
			pf := netip.PrefixFrom(ev.Peer, ev.Peer.BitLen()).String()
			if egress[pf] {
				continue
			}
			if !ev.Peer.Is4() || !(ev.Peer.IsPrivate() || ev.Peer.IsLoopback()) {
				flag("egress", pf, "public_destination")
				continue
			}
			if len(p.Egress) < MaxPrefixes {
				egress[pf] = true
				p.Egress = append(p.Egress, pf)
				res.Added = append(res.Added, "egress "+pf)
			}
		case ReasonIngress:
			if p.Ingress == nil || !ev.Peer.IsValid() || !portLocked(p.Ingress, ev.Port) {
				continue
			}
			pf := netip.PrefixFrom(ev.Peer, ev.Peer.BitLen()).String()
			if !seen[pf] && len(p.Ingress.Seen) < MaxPrefixes {
				seen[pf] = true
				p.Ingress.Seen = append(p.Ingress.Seen, pf)
			}
			if WouldRefuse(p.Ingress, ev.Peer) {
				flag("ingress", pf, "source_outside_lock")
			}
		}
	}
	if len(res.Added) > 0 {
		p.LastNew = now.UTC().Format(time.RFC3339)
	}
	sort.Strings(res.Added)
	p.normalize()
	return res
}
