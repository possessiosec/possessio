// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package indicators runs deterministic web shell indicators, on the host in mode B and in the collector in mode A
// (BK-N53). A match is a signal for a human or a proposal, never a verdict.
package indicators

import (
	"regexp"
	"sort"
)

// MaxContent is the most bytes evaluated per file (BK-N52).
const MaxContent = 1 << 20

// Rule names.
const (
	RuleEvalDecoded  = "eval_decoded_input"
	RuleExecRequest  = "exec_fed_by_request"
	RuleJSPExec      = "jsp_runtime_exec_parameter"
	RuleASPEval      = "asp_eval_request"
	RuleLongEncoded  = "long_encoded_literal"
	RuleKnownMarker  = "known_web_shell_marker"
	RulePregReplaceE = "preg_replace_eval_modifier"
)

// LongEncodedRun is the shortest base64-looking run that counts.
const LongEncodedRun = 2000

var rules = []struct {
	name string
	re   *regexp.Regexp
}{
	{RuleEvalDecoded, regexp.MustCompile(`(?i)\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(`)},
	{RuleExecRequest, regexp.MustCompile(`(?i)\b(system|exec|shell_exec|passthru|popen|proc_open|assert)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)\b`)},
	{RuleJSPExec, regexp.MustCompile(`Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*request\s*\.\s*getParameter`)},
	{RuleASPEval, regexp.MustCompile(`(?i)\b(eval|execute)\s*\(?\s*request\s*[\(\.]`)},
	{RuleKnownMarker, regexp.MustCompile(`(?i)\b(c99shell|r57shell|b374k|wso shell|filesman|weevely)\b`)},
	{RulePregReplaceE, regexp.MustCompile(`(?i)preg_replace\s*\(\s*['"]/[^'"]*/[a-z]*e[a-z]*['"]`)},
}

// Evaluate returns the names of the rules that match, sorted.
func Evaluate(content []byte) []string {
	if len(content) > MaxContent {
		content = content[:MaxContent]
	}
	var out []string
	for _, r := range rules {
		if r.re.Match(content) {
			out = append(out, r.name)
		}
	}
	if longRun(content) {
		out = append(out, RuleLongEncoded)
	}
	sort.Strings(out)
	return out
}

// longRun is done by hand: RE2 caps repetition counts at 1000.
func longRun(b []byte) bool {
	n := 0
	for _, c := range b {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
			n++
			if n >= LongEncodedRun {
				return true
			}
		} else {
			n = 0
		}
	}
	return false
}
