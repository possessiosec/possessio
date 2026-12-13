// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package alert

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severities, in rising order.
const (
	Warn     = "warn"
	Critical = "critical"
)

// Alarm is one condition that is true now. Key identifies it across
// rounds (for example "disk.free" or "quota.trail.retention").
type Alarm struct {
	Key      string `json:"key"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

type tracked struct {
	Alarm
	since    time.Time
	notified time.Time
}

// Active is an alarm as the console shows it.
type Active struct {
	Alarm
	Since time.Time `json:"since"`
}

// Notifier turns rounds of alarms into as few messages as possible: one
// message when something starts, escalates or ends, a reminder while it
// stays (Repeat), and never more than MaxPerHour messages; what does not fit
// is counted and told in the next message (BK-OP22, BK-OP23).
type Notifier struct {
	Repeat     time.Duration
	MaxPerHour int
	Host       string // shown in the subject, so several servers can share a mailbox

	cur        map[string]*tracked
	pendEnded  []Alarm // ended while the hourly cap held messages back
	sent       []time.Time
	suppressed int
}

func (n *Notifier) repeat() time.Duration {
	if n.Repeat > 0 {
		return n.Repeat
	}
	return 6 * time.Hour
}

func (n *Notifier) max() int {
	if n.MaxPerHour > 0 {
		return n.MaxPerHour
	}
	return 12
}

// Active lists the alarms in force, most severe first.
func (n *Notifier) Active() []Active {
	var out []Active
	for _, t := range n.cur {
		out = append(out, Active{t.Alarm, t.since})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity == Critical
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// Update takes this round's alarms and returns the message to send, or nil.
func (n *Notifier) Update(now time.Time, alarms []Alarm) *Message {
	if n.cur == nil {
		n.cur = map[string]*tracked{}
	}
	var started, worse, reminded, ended []Alarm
	seen := map[string]bool{}
	for _, a := range alarms {
		seen[a.Key] = true
		t, ok := n.cur[a.Key]
		switch {
		case !ok:
			n.cur[a.Key] = &tracked{Alarm: a, since: now}
			started = append(started, a)
		case a.Severity == Critical && t.Severity != Critical:
			t.Alarm = a
			worse = append(worse, a)
		default:
			t.Alarm = a
			if now.Sub(t.notified) >= n.repeat() {
				reminded = append(reminded, a)
			}
		}
	}
	for k, t := range n.cur {
		if !seen[k] {
			ended = append(ended, t.Alarm)
			delete(n.cur, k)
		}
	}
	ended = append(n.pendEnded, ended...)
	n.pendEnded = nil
	if len(started)+len(worse)+len(reminded)+len(ended) == 0 {
		return nil
	}
	cut := 0
	for cut < len(n.sent) && now.Sub(n.sent[cut]) >= time.Hour {
		cut++
	}
	n.sent = n.sent[cut:]
	if len(n.sent) >= n.max() {
		n.suppressed++
		n.pendEnded = ended
		// Mark nothing as notified: the next allowed message carries it all.
		for _, a := range started {
			n.cur[a.Key].notified = time.Time{}
		}
		return nil
	}
	n.sent = append(n.sent, now)
	for _, l := range [][]Alarm{started, worse, reminded} {
		for _, a := range l {
			n.cur[a.Key].notified = now
		}
	}
	return n.render(now, started, worse, reminded, ended)
}

func (n *Notifier) render(now time.Time, started, worse, reminded, ended []Alarm) *Message {
	crit := 0
	for _, t := range n.cur {
		if t.Severity == Critical {
			crit++
		}
	}
	var subj string
	switch {
	case crit > 0:
		subj = fmt.Sprintf("[Possessio %s] CRÍTICO: %d alarme(s) ativo(s)", n.Host, len(n.cur))
	case len(n.cur) > 0:
		subj = fmt.Sprintf("[Possessio %s] aviso: %d alarme(s) ativo(s)", n.Host, len(n.cur))
	default:
		subj = fmt.Sprintf("[Possessio %s] tudo normalizado", n.Host)
	}
	var b strings.Builder
	sec := func(title string, l []Alarm) {
		if len(l) == 0 {
			return
		}
		sort.Slice(l, func(i, j int) bool { return l[i].Key < l[j].Key })
		fmt.Fprintf(&b, "%s\n", title)
		for _, a := range l {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", sevName(a.Severity), a.Title, a.Detail)
		}
		b.WriteString("\n")
	}
	sec("Novos:", started)
	sec("Agravados:", worse)
	sec("Ainda ativos:", reminded)
	sec("Resolvidos:", ended)
	if n.suppressed > 0 {
		fmt.Fprintf(&b, "%d mensagem(ns) deixaram de sair pelo limite de %d por hora; este resumo inclui o que elas teriam dito.\n\n", n.suppressed, n.max())
		n.suppressed = 0
	}
	fmt.Fprintf(&b, "Servidor: %s\nHora: %s\nDetalhes na console, tela Início.\n", n.Host, now.UTC().Format(time.RFC3339))
	return &Message{Subject: subj, Body: b.String()}
}

func sevName(s string) string {
	if s == Critical {
		return "CRÍTICO"
	}
	return "aviso"
}
