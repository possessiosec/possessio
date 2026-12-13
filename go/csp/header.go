// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"mime"
	"strings"
)

// ReportGroup is the Reporting API endpoint name the edge declares (BK-CP11).
const ReportGroup = "possessio-csp"

// Header is one response header the edge appends. The edge never replaces nor removes a header the legacy
// application sent: several Content-Security-Policy headers are all enforced by the browser, so the one added here
// can only tighten what the application already declared (BK-CP10).
type Header struct{ Name, Value string }

// IsDocument reports whether a response is an HTML document, the only kind that gets a policy (BK-CP12).
func IsDocument(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return mt == "text/html" || mt == "application/xhtml+xml"
}

// IsScript reports whether a response is a script for integrity purposes (BK-CP30).
func IsScript(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	switch mt {
	case "text/javascript", "application/javascript", "application/x-javascript", "application/ecmascript",
		"text/ecmascript", "module/javascript":
		return true
	}
	return false
}

// withReporting appends the report destinations to a policy that does not name its own (BK-CP11).
func withReporting(policy, reportPath string) string {
	lp := strings.ToLower(policy)
	if strings.Contains(lp, "report-uri") || strings.Contains(lp, "report-to") {
		return policy
	}
	p := strings.TrimRight(strings.TrimSpace(policy), "; ")
	return p + "; report-uri " + reportPath + "; report-to " + ReportGroup
}

// Headers returns the headers to append to an HTML response of the route. Nil route or a route without policies:
// nothing.
func (p *Policy) Headers(r *Route) []Header {
	if r == nil || (r.Enforce == "" && r.ReportOnly == "") {
		return nil
	}
	out := []Header{{"reporting-endpoints", ReportGroup + `="` + p.ReportPath + `"`}}
	if r.Enforce != "" {
		out = append(out, Header{"content-security-policy", withReporting(r.Enforce, p.ReportPath)})
	}
	if r.ReportOnly != "" {
		out = append(out, Header{"content-security-policy-report-only", withReporting(r.ReportOnly, p.ReportPath)})
	}
	return out
}
