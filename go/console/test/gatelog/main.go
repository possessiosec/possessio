// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command gatelog writes a decision log with the real gate writer
// (gate.JSONDecisionLog, chained), for go/console/test/local-e2e.sh: a day of
// traffic on three routes with refusals and monitor findings. Never packaged.
package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"possessiosec.com/possessio/go/gate"
)

func main() {
	f := os.Stdout                                            // usage: gatelog > FILE
	l := gate.NewJSONDecisionLog(f, 1<<16, "e2e-config-hash") // the real gate starts the chain at its configuration hash
	now := time.Now().UTC()
	for h := 23; h >= 0; h-- {
		at := now.Add(-time.Duration(h) * time.Hour)
		n := 40 + (h*37)%60
		for i := 0; i < n; i++ {
			l.Record(gate.DecisionRecord{At: at, Method: "POST", Route: "pix", Mode: "enforce", Decision: "allow", Status: 200})
		}
		for i := 0; i < 2+(h%3); i++ {
			l.Record(gate.DecisionRecord{At: at, Method: "POST", Route: "pix", Mode: "enforce", Decision: "deny", Status: 401, Reason: "proof.MISSING"})
		}
		if h == 3 {
			for i := 0; i < 25; i++ {
				l.Record(gate.DecisionRecord{At: at, Method: "POST", Route: "login", Mode: "enforce", Decision: "deny", Status: 401, Reason: "proof.REPLAY"})
			}
		}
		for i := 0; i < 3; i++ {
			l.Record(gate.DecisionRecord{At: at, Method: "GET", Route: "accounts", Mode: "monitor", Decision: "monitor-allow", Status: 200, Reason: "binding.MISMATCH"})
		}
		time.Sleep(5 * time.Millisecond) // the writer's queue drains between hours
	}
	l.Close()
	if err := f.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		fmt.Fprintln(os.Stderr, err) // pipe or terminal cannot sync; a file can
	}
}
