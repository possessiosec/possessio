// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"sort"
	"strings"
)

// Change é uma diferença entre o modelo aprovado e um modelo novo, para a pessoa que vai aprovar ver o que
// mudou na aplicação (deriva) antes de assinar.
type Change struct {
	Class string `json:"class"`
	Step  string `json:"step"`
	Kind  string `json:"kind"` // step_added, step_removed, rule_changed, rule_removed, transition_added, transition_removed, repeat_changed
	Note  string `json:"note,omitempty"`
}

// Diff lista o que mudou de old para neu, em ordem estável. Alargar (passo novo, regra que some, transição nova,
// repetição maior) aparece igual a apertar: quem decide é a pessoa.
func Diff(old, neu Model) []Change {
	var out []Change
	for _, c := range unionKeys(old.Classes, neu.Classes) {
		o, n := old.Classes[c], neu.Classes[c]
		for _, st := range unionKeys(o, n) {
			oi, inO := o[st]
			ni, inN := n[st]
			switch {
			case !inO:
				out = append(out, Change{c, st, "step_added", ""})
				continue
			case !inN:
				out = append(out, Change{c, st, "step_removed", ""})
				continue
			}
			switch {
			case oi.Rule != nil && ni.Rule == nil:
				out = append(out, Change{c, st, "rule_removed", strings.Join(oi.Rule.AnyOf, " | ")})
			case ni.Rule != nil && (oi.Rule == nil || strings.Join(oi.Rule.AnyOf, "\x00") != strings.Join(ni.Rule.AnyOf, "\x00")):
				out = append(out, Change{c, st, "rule_changed", strings.Join(ni.Rule.AnyOf, " | ")})
			}
			for _, to := range unionKeys(oi.Next, ni.Next) {
				_, a := oi.Next[to]
				_, b := ni.Next[to]
				switch {
				case !a && b:
					out = append(out, Change{c, st, "transition_added", to})
				case a && !b:
					out = append(out, Change{c, st, "transition_removed", to})
				}
			}
			if oi.MaxRepeat != ni.MaxRepeat {
				out = append(out, Change{c, st, "repeat_changed", ""})
			}
		}
	}
	return out
}

func unionKeys[V any](a, b map[string]V) []string {
	seen := map[string]bool{}
	var out []string
	for k := range a {
		seen[k] = true
		out = append(out, k)
	}
	for k := range b {
		if !seen[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
