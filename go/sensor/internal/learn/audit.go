// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package learn is the learning mode of the optional, privileged
// possessio-tracer (sensor-learn.md, S-0051, BK-AP01..BK-AP40): it reads the
// host's audit log and the AppArmor messages of a subject put in complain
// mode, turns them into sets with counters, flags a shell started by the
// application runtime at once, and writes the rules and the complain profile
// the tracer installs. It never builds the enforce profile: the console does,
// and an administrator applies it on the server.
package learn

import (
	"encoding/hex"
	"strconv"
	"strings"
)

// Record is one line of the audit log (or one kernel audit line of kern.log
// or messages) split into its fields.
type Record struct {
	Type   string
	Serial string // "1733100000.123:4567": timestamp and serial, the event id
	Fields map[string]string
	Quoted map[string]bool
}

// maxLine: audit lines longer than this are not parsed (a hostile EXECVE can be long).
const maxLine = 16 << 10

// ParseLine reads "type=SYSCALL msg=audit(1733100000.123:4567): a=b c="d" ..."
// and the kernel form "... audit: type=1400 audit(1733100000.123:4567): ...".
// The enriched suffix after the group separator (0x1d) is dropped. It returns
// false for a line it cannot read; nothing is guessed.
func ParseLine(s string) (Record, bool) {
	if len(s) > maxLine {
		return Record{}, false
	}
	if i := strings.IndexByte(s, 0x1d); i >= 0 {
		s = s[:i]
	}
	var r Record
	i := strings.Index(s, "type=")
	if i < 0 {
		return r, false
	}
	s = s[i+len("type="):]
	sp := strings.IndexByte(s, ' ')
	if sp <= 0 {
		return r, false
	}
	r.Type = s[:sp]
	s = s[sp+1:]
	a := strings.Index(s, "audit(")
	if a < 0 {
		return r, false
	}
	s = s[a+len("audit("):]
	e := strings.Index(s, "):")
	if e <= 0 {
		return r, false
	}
	r.Serial = s[:e]
	if !validSerial(r.Serial) {
		return r, false
	}
	r.Fields, r.Quoted = fields(s[e+2:])
	switch r.Type { // the kernel form names AVC and USER_AVC by number
	case "1400":
		r.Type = "AVC"
	case "1107":
		r.Type = "USER_AVC"
	}
	return r, true
}

func validSerial(s string) bool {
	c := strings.IndexByte(s, ':')
	if c <= 0 || c == len(s)-1 {
		return false
	}
	for _, ch := range s {
		if ch != '.' && ch != ':' && (ch < '0' || ch > '9') {
			return false
		}
	}
	return true
}

// Time of a serial in Unix seconds (0 when unreadable).
func (r Record) Time() int64 {
	s := r.Serial
	if d := strings.IndexByte(s, '.'); d > 0 {
		s = s[:d]
	} else if c := strings.IndexByte(s, ':'); c > 0 {
		s = s[:c]
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// fields splits key=value pairs; values may be double quoted (no escapes in
// the audit format) or bare. Later duplicates are ignored.
func fields(s string) (map[string]string, map[string]bool) {
	out, quoted := map[string]string{}, map[string]bool{}
	for len(s) > 0 && len(out) < 128 {
		s = strings.TrimLeft(s, " ")
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			break
		}
		k := s[:eq]
		if strings.ContainsAny(k, " \"") {
			// "msg='op=... '" in USER records: skip the stray token
			if sp := strings.IndexByte(s, ' '); sp > 0 {
				s = s[sp+1:]
				continue
			}
			break
		}
		s = s[eq+1:]
		var v string
		q := false
		switch {
		case strings.HasPrefix(s, "\""):
			end := strings.IndexByte(s[1:], '"')
			if end < 0 {
				return out, quoted
			}
			v, s, q = s[1:1+end], s[2+end:], true
		case strings.HasPrefix(s, "'"):
			end := strings.IndexByte(s[1:], '\'')
			if end < 0 {
				return out, quoted
			}
			v, s, q = s[1:1+end], s[2+end:], true
		default:
			sp := strings.IndexByte(s, ' ')
			if sp < 0 {
				v, s = s, ""
			} else {
				v, s = s[:sp], s[sp+1:]
			}
		}
		if _, dup := out[k]; !dup {
			out[k], quoted[k] = v, q
		}
	}
	return out, quoted
}

// Str returns a string field: auditd hex encodes any string with a space,
// quote or control character and quotes the others, so an unquoted value of
// even length made of hex digits is decoded. "(null)" and "?" are empty.
func (r Record) Str(k string) string {
	v, ok := r.Fields[k]
	if !ok || v == "(null)" || v == "?" {
		return ""
	}
	if r.Quoted[k] || len(v) == 0 || len(v)%2 != 0 {
		return v
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		return v
	}
	return string(b)
}

// Num returns a numeric field as written ("" when absent).
func (r Record) Num(k string) string { return r.Fields[k] }

// Event groups the records of one audit serial.
type Event struct {
	Serial  string
	Records []Record
}

// First record of a type, or nil.
func (e Event) First(typ string) *Record {
	for i := range e.Records {
		if e.Records[i].Type == typ {
			return &e.Records[i]
		}
	}
	return nil
}

// All records of a type.
func (e Event) All(typ string) []Record {
	var out []Record
	for _, r := range e.Records {
		if r.Type == typ {
			out = append(out, r)
		}
	}
	return out
}

// Assembler groups consecutive records by serial. A record of a new serial,
// an EOE record or Flush closes the open event. AVC records stand alone when
// they come from the kernel log (no SYSCALL follows them there).
type Assembler struct {
	open   *Event
	events []Event
}

// maxRecordsPerEvent caps one event (an execve with many arguments can split).
const maxRecordsPerEvent = 64

// Add takes one record.
func (a *Assembler) Add(r Record) {
	if a.open != nil && a.open.Serial != r.Serial {
		a.close()
	}
	if r.Type == "EOE" {
		a.close()
		return
	}
	if a.open == nil {
		a.open = &Event{Serial: r.Serial}
	}
	if len(a.open.Records) < maxRecordsPerEvent {
		a.open.Records = append(a.open.Records, r)
	}
}

func (a *Assembler) close() {
	if a.open != nil {
		a.events = append(a.events, *a.open)
		a.open = nil
	}
}

// Flush closes the open event and returns every complete event.
func (a *Assembler) Flush() []Event {
	a.close()
	out := a.events
	a.events = nil
	return out
}
