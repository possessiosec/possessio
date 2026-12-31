// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"

	"possessiosec.com/possessio/go/waf"
	"possessiosec.com/possessio/go/waf/positive"
)

// exactModel is the positive model at path when it knows a file by its exact path, or nil. A model that cannot be read
// excuses nothing: every match counts, as without a model.
func exactModel(path string) *positive.Model {
	if path == "" {
		return nil
	}
	raw, err := readOperatorFile(path)
	if err == nil {
		var m *positive.Model
		if m, err = positive.Parse(raw); err == nil {
			if m.HasExact() {
				return m
			}
			return nil
		}
	}
	fmt.Fprintf(os.Stderr, "possessio-waf: positive model not read, every match counts: %v\n", err)
	return nil
}

// addMatches puts the matches of the WAF log in the window (BK-WAF31). What rule 933180 alone matched on a file before
// the model m learned it is left out (BK-WAF75): the WAF in place accepts that request, so it is not a false refusal.
// The proof is the shape the WAF logged for the same request, whose keyed hash is the path the model learned. A request
// with no such shape, or that any other rule matched, counts.
func addMatches(w *waf.Window, wafLog string, m *positive.Model) error {
	known := map[string]bool{}
	if m != nil {
		if err := eachLine(wafLog, func(l string) {
			if tx, s, ok := positive.ParseShapeLine(l); ok && m.KnowsExact(s) {
				known[tx] = true
			}
		}); err != nil {
			return err
		}
	}
	hits, held := ruleHits{}, []waf.Match{}
	if err := eachLine(wafLog, func(l string) {
		switch x, ok := waf.ParseWAFLine(l); {
		case !ok:
		case known[x.TxID]:
			hits.add(x)
			held = append(held, x)
		default:
			w.AddMatch(x)
		}
	}); err != nil {
		return err
	}
	for _, x := range held {
		if !hits[x.TxID].onlyCall() {
			w.AddMatch(x)
		}
	}
	return nil
}
