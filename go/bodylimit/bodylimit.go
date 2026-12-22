// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package bodylimit holds the request body limit of a protected application (BK-UL01): the one number the console
// checks, apps.sh writes to the edge, the relay, the WAF and the gate, so every layer refuses the same body with 413.
//
// The limit is inclusive: a body of exactly Limit bytes passes, Limit+1 is refused.
package bodylimit

import (
	"fmt"
	"strconv"
)

const (
	// Default is the limit of an application that does not set one: 64 KiB, the body the edge, the WAF and the gate
	// have always held whole.
	Default = 64 << 10
	// Min is the smallest limit an administrator can choose (the WAF's lower bound).
	Min = 1 << 10
	// Max is the hard ceiling (BK-UL02). Above it the gate's inspection budget, scaled to the body (Budget), would
	// pass four times the budget sized for 256 KiB, and the edge would hold more than Envoy's default 1 MiB per
	// connection. The WAF reads a binary multipart body of 1 MiB in about 30 ms, well inside its 0.2 s budget; a text
	// body above about 36 KiB already overruns it (ST-1097), whatever the limit.
	Max = 1 << 20
	// WAFTextBudget is the largest text body the WAF inspects inside its 0.2 s budget today (ST-1097, about 5 ms of
	// CPU per KB of form or JSON): above it a text body gets 504 at the edge even when the limit lets it through.
	WAFTextBudget = 36 << 10
	// BudgetUnit is the body size the gate's per-request inspection budget is sized for (the largest legitimate body of
	// the cost corpus, 256 KB of text, fits it with 1.5x margin).
	BudgetUnit = 256 << 10
	// MetadataKey is the gRPC metadata key the edge sets on the WAF's ext_proc stream of an application with a limit
	// other than Default (ExtProcPerRoute overrides): the client never reaches it.
	MetadataKey = "x-possessio-body-limit"
)

// Check refuses a limit outside Min..Max.
func Check(n int) error {
	if n < Min || n > Max {
		return fmt.Errorf("body limit %d outside %d..%d bytes", n, Min, Max)
	}
	return nil
}

// Parse reads a limit written as decimal bytes, without sign, spaces or leading zeros, and checks it.
func Parse(s string) (int, error) {
	if s == "" || len(s) > 8 || s[0] == '0' {
		return 0, fmt.Errorf("body limit %q: decimal bytes", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("body limit %q: decimal bytes", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("body limit %q: decimal bytes", s)
	}
	return n, Check(n)
}

// OrDefault is n, or Default when n is zero (not set).
func OrDefault(n int) int {
	if n == 0 {
		return Default
	}
	return n
}

// Budget is how many times the gate's per-request inspection budget a body of n bytes gets: one up to BudgetUnit, then
// one more per started BudgetUnit, at most Max/BudgetUnit. The budget follows the bytes that arrived, never the limit,
// so the inspection cost per received byte is never above what a 64 KiB body may cost today (BK-UL04, ST-1122).
func Budget(n int) int {
	if n <= BudgetUnit {
		return 1
	}
	if n > Max {
		n = Max
	}
	return (n + BudgetUnit - 1) / BudgetUnit
}

// Cost is what a limit means for the layers, for the console to show before the administrator applies it (BK-UL07).
// The WAF figures are the measured averages of ST-1097 (form or JSON text: about 5 ms of CPU per KiB; multipart with a
// binary file: about 2 ms per 64 KiB), not a promise: the WAF has 200 ms per request (WAFBudgetMs).
type Cost struct {
	Limit int `json:"limit"`
	// WAFTextMs and WAFBinaryMs are the WAF's CPU for a body of Limit bytes of text and of multipart with a binary file.
	WAFTextMs   int `json:"waf_text_ms"`
	WAFBinaryMs int `json:"waf_binary_ms"`
	// TextOverWAF: a text body at the limit overruns the WAF's budget and gets 504 at the edge.
	TextOverWAF bool `json:"text_over_waf"`
	// BinaryOverWAF: a multipart body at the limit overruns it too.
	BinaryOverWAF bool `json:"binary_over_waf"`
	// GateBudget is how many times the gate's inspection budget a body at the limit gets (Budget).
	GateBudget int `json:"gate_budget"`
}

// WAFBudgetMs is the WAF's time per request at the edge (ext_proc message_timeout of 0.2 s).
const WAFBudgetMs = 200

// CostOf estimates the cost of a limit of n bytes.
func CostOf(n int) Cost {
	n = OrDefault(n)
	c := Cost{Limit: n, WAFTextMs: (n*5 + 1023) / 1024, WAFBinaryMs: (n*2 + (64 << 10) - 1) / (64 << 10), GateBudget: Budget(n)}
	c.TextOverWAF = n > WAFTextBudget
	c.BinaryOverWAF = c.WAFBinaryMs > WAFBudgetMs
	return c
}

// H2Streams is the number of HTTP/2 streams per connection the edge allows when the largest limit among the
// applications is maxLimit (BK-UL06): each stream's window is the largest limit, so the streams fall until streams
// times window is at most 8 MiB per connection, never below 8 nor above the reference 100. deploy/container/apps.sh
// applies the same rule.
func H2Streams(maxLimit int) int {
	if maxLimit <= Default {
		return 100
	}
	return min(100, max(8, (8<<20)/maxLimit))
}
