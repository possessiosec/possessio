// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"regexp"
	"strconv"
	"strings"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Match is one rule match as possessio-waf logs it (BK-WAF22): no request values.
type Match struct {
	Rule       int
	Severity   string
	Disruptive bool
	TxID       string // Envoy's x-request-id
	Path       string
}

// Inbound anomaly evaluation rules of CRS 4: a match means the request is (or in monitor would be) blocked.
const (
	ruleInboundAnomaly      = 949110
	ruleInboundAnomalyPhase = 949111
)

// Blocking says whether the match decides a block: the CRS inbound anomaly evaluation, or a disruptive rule outside
// the CRS id range (a rule the operator wrote).
func (m Match) Blocking() bool {
	if m.Rule == ruleInboundAnomaly || m.Rule == ruleInboundAnomalyPhase {
		return true
	}
	return m.Disruptive && (m.Rule < 900000 || m.Rule > 999999)
}

// ScoreOnly says whether the match is the CRS anomaly evaluation, which adds up the score of the other rules.
func (m Match) ScoreOnly() bool {
	return m.Rule == ruleInboundAnomaly || m.Rule == ruleInboundAnomalyPhase
}

var wafLine = regexp.MustCompile(`possessio-waf rule=([0-9]{1,9}) severity=([a-z]{1,16}) disruptive=(true|false) tx="([A-Za-z0-9._:-]{1,128})" path="([^"]{0,256})"$`)

// ParseWAFLine reads one line of the possessio-waf log. Lines that are not a rule match are ignored (ok false).
func ParseWAFLine(line string) (Match, bool) {
	g := wafLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	if g == nil {
		return Match{}, false
	}
	id, err := strconv.Atoi(g[1])
	if err != nil {
		return Match{}, false
	}
	return Match{Rule: id, Severity: g[2], Disruptive: g[3] == "true", TxID: g[4], Path: g[5]}, true
}

// Access is one line of the Envoy access log in the reference JSON format (deploy/envoy/envoy.yaml):
// {"request_id": %REQ(X-REQUEST-ID)%, "code": %RESPONSE_CODE%, "flags": %RESPONSE_FLAGS%,
//
//	"upstream": %UPSTREAM_HOST%, "source": %DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%}
type Access struct {
	RequestID string
	Code      int
	Flags     string
	Upstream  string
	Source    string
	// PeerCert is the SHA-256 fingerprint of the client certificate ("peer_cert" in the reference format), in
	// lowercase hex; empty when the line has none or the client presented no certificate.
	PeerCert string
}

// GateAllowed says whether the gate allowed the request: it reached the backend and ext_authz did not refuse it.
func (a Access) GateAllowed() bool {
	return !strings.Contains(a.Flags, "UAEX") && a.Upstream != "" && a.Upstream != "-"
}

// ParseAccessLine reads one access log line with the strict parser (duplicate keys and wrong types refused).
func ParseAccessLine(line string) (Access, bool) {
	obj, err := jsonstrict.ParseObject(strings.TrimSpace(line))
	if err != nil {
		return Access{}, false
	}
	str := func(k string) (string, bool) { s, ok := obj[k].(string); return s, ok }
	id, ok1 := str("request_id")
	flags, ok2 := str("flags")
	up, ok3 := str("upstream")
	src, ok4 := str("source")
	code, ok5 := obj["code"].(int64)
	if !(ok1 && ok2 && ok3 && ok4 && ok5) || id == "" || code < 0 || code > 999 {
		return Access{}, false
	}
	cert, _ := str("peer_cert")
	if cert = strings.ToLower(cert); len(cert) != 64 || strings.Trim(cert, "0123456789abcdef") != "" {
		cert = ""
	}
	return Access{RequestID: id, Code: int(code), Flags: flags, Upstream: up, Source: src, PeerCert: cert}, true
}
