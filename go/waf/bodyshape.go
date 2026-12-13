// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import "fmt"

// Local refusals of the body's shape (BK-WAF43 to BK-WAF46). Coraza keeps the first 1000 arguments of a request
// and drops the rest without inspecting them, so a payload placed after the thousandth argument reached the
// backend unseen; PHP's multipart parser, among others, failed on many parts, many headers per part or deeply
// nested field names before any code of the application ran (CVE-2026-109618/109619). Each rule only adds a
// refusal; none of them reads a request value into the log.
const (
	RuleArgumentsDropped  = 18030 // more arguments than the engine keeps: the rest would pass uninspected
	RuleDeepNesting       = 18031 // a field name nested more than maxNesting levels (a[b][c]...)
	RuleMultipartNoLength = 18032 // a multipart body without Content-Length (chunked)
	RulePartHeaders       = 18033 // more part headers in a multipart body than maxPartHeaders
)

const (
	// maxArgs is CRS's own recommended tx.max_num_args; rule 920380 then scores a request with more arguments.
	maxArgs = 255
	// maxNesting is half of PHP's max_input_nesting_level (64): no API field is nested that deep.
	maxNesting = 32
	// maxPartHeaders allows two headers (Content-Disposition, Content-Type) for each of maxArgs parts and some room.
	maxPartHeaders = 600
)

// bodyShapeRules runs in the CRS engine, after the CRS setup, so it follows the engine's mode (BK-WAF30).
var bodyShapeRules = []string{
	fmt.Sprintf(`SecAction "id:18034,phase:1,pass,nolog,t:none,setvar:tx.max_num_args=%d"`, maxArgs),
	`SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:18030,phase:2,t:none,deny,status:413,log,severity:CRITICAL"`,
	fmt.Sprintf(`SecRule ARGS_NAMES "@rx (?:\[[^\]]*\]){%d}" "id:18031,phase:2,t:none,deny,status:403,log,severity:CRITICAL"`, maxNesting+1),
	`SecRule REQUEST_HEADERS:Content-Type "@rx ^\s*multipart/" "id:18032,phase:1,t:none,t:lowercase,deny,status:411,log,severity:CRITICAL,chain"`,
	`SecRule &REQUEST_HEADERS:Content-Length "@eq 0" "t:none"`,
	fmt.Sprintf(`SecRule &MULTIPART_PART_HEADERS "@gt %d" "id:18033,phase:2,t:none,deny,status:413,log,severity:CRITICAL"`, maxPartHeaders),
}

// localRefusal says whether id is a local refusal rule. DetectionOnly logs every match as not disruptive; a local
// refusal is logged as disruptive in monitor too, as RuleBodyLimit is, so readiness counts what enforce would refuse.
func localRefusal(id int) bool {
	switch id {
	case RuleArgumentsDropped, RuleDeepNesting, RuleMultipartNoLength, RulePartHeaders,
		RuleMultiRange, RuleShortName, RuleRangeHeaders:
		return true
	}
	return false
}
