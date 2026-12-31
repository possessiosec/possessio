// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package waf is possessio-waf: the signature WAF in front of the gate (Coraza with OWASP CRS, native Go), called by
// Envoy over ext_proc before ext_authz, and the readiness rule that moves it from monitor to enforce (S-0021).
package waf

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"possessiosec.com/possessio/go/bodylimit"
)

// Mode is the WAF engine mode. There is no "off": the filter is either present or removed from the listener.
type Mode string

const (
	ModeMonitor Mode = "monitor" // SecRuleEngine DetectionOnly: evaluates and logs, never blocks
	ModeEnforce Mode = "enforce" // SecRuleEngine On: blocks when the inbound anomaly score reaches the threshold
)

// ProofHeaders are verified cryptographically by the gate. They are base64url, JWS or certificate PEM, which CRS
// reads as noise, so CRS does not inspect them (BK-WAF14). Cookies are not in the list and stay inspected.
// Local rule ids are 18001..18003, 18020..18022 and 18030..18034 (bodyshape.go), outside the 900000..999999 range CRS reserves;
// 18060 (control.go) is checked before the engine, in every mode.
var ProofHeaders = []string{
	"authorization",
	"dpop",
	"x-forwarded-client-cert",
	"possessio-signature",
	"possessio-context",
	"secure-session-response",
}

// Config is the WAF configuration for one Envoy listener.
type Config struct {
	Mode             Mode
	ParanoiaLevel    int // CRS blocking paranoia level, 1 to 4
	InboundThreshold int // CRS inbound anomaly score threshold, 1 to 20 (CRS default 5)
	BodyLimit        int // largest request body inspected, in bytes (inclusive); larger bodies are refused
	// BodyLimitMax is the largest body the engines hold (BK-UL05): an application whose edge virtual host declares a
	// larger limit (bodylimit.MetadataKey) is inspected up to its own limit, never above this. Zero is BodyLimit.
	BodyLimitMax         int
	ExtraExcludedHeaders []string // more headers that carry proofs; lowercase token characters only
	// AllowedMethods replaces the CRS list of allowed HTTP methods (rule 911100). Empty keeps the CRS default
	// (GET HEAD POST OPTIONS), which refuses PUT, PATCH and DELETE: a REST backend needs them declared here, or its
	// legitimate traffic is blocked. Only the methods Envoy itself lets through can be listed, and GET is required.
	AllowedMethods []string
}

// RESTMethods are the methods the edge Envoy forwards (the reference listener answers 405 to anything else).
var RESTMethods = []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"}

// Default is the reference configuration: CRS paranoia level 1, threshold 5, 64 KiB of body.
func Default(m Mode) Config {
	return Config{Mode: m, ParanoiaLevel: 1, InboundThreshold: 5, BodyLimit: 64 << 10}
}

var headerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Validate refuses a configuration that would weaken the WAF or inject directives.
func (c Config) Validate() error {
	if c.Mode != ModeMonitor && c.Mode != ModeEnforce {
		return fmt.Errorf("waf: mode %q: only monitor or enforce", c.Mode)
	}
	if c.ParanoiaLevel < 1 || c.ParanoiaLevel > 4 {
		return fmt.Errorf("waf: paranoia level %d outside 1..4", c.ParanoiaLevel)
	}
	if c.InboundThreshold < 1 || c.InboundThreshold > 20 {
		return fmt.Errorf("waf: inbound threshold %d outside 1..20", c.InboundThreshold)
	}
	if c.BodyLimit < 1024 || c.BodyLimit > 16<<20 {
		return fmt.Errorf("waf: body limit %d outside 1 KiB..16 MiB", c.BodyLimit)
	}
	if c.BodyLimitMax != 0 && (c.BodyLimitMax < c.BodyLimit || c.BodyLimitMax > 16<<20) {
		return fmt.Errorf("waf: largest body limit %d outside %d..16 MiB", c.BodyLimitMax, c.BodyLimit)
	}
	seen := map[string]bool{}
	for _, m := range c.AllowedMethods {
		ok := false
		for _, r := range RESTMethods {
			ok = ok || m == r
		}
		if !ok {
			return fmt.Errorf("waf: allowed method %q: only %s", m, strings.Join(RESTMethods, " "))
		}
		if seen[m] {
			return fmt.Errorf("waf: allowed method %q listed twice", m)
		}
		seen[m] = true
	}
	if len(c.AllowedMethods) > 0 && !seen["GET"] {
		return fmt.Errorf("waf: allowed methods must include GET")
	}
	for _, h := range c.ExtraExcludedHeaders {
		if !headerName.MatchString(h) {
			return fmt.Errorf("waf: excluded header %q is not a lowercase header name", h)
		}
		if h == "cookie" || h == "host" || h == "user-agent" || h == "content-type" || h == "referer" {
			return fmt.Errorf("waf: header %q carries attack payloads and stays inspected", h)
		}
	}
	return nil
}

// engineLimit is the largest body an engine holds: BodyLimitMax, or BodyLimit when it is not set.
func (c Config) engineLimit() int { return max(c.BodyLimit, c.BodyLimitMax) }

// requestLimit is the limit of one request: the one the edge declared for the application, when it is a valid limit
// the engines can hold, else BodyLimit. A malformed or larger declaration never raises the limit (fails closed).
func (c Config) requestLimit(declared string) int {
	if declared == "" {
		return c.BodyLimit
	}
	n, err := bodylimit.Parse(declared)
	if err != nil || n > c.engineLimit() {
		return c.BodyLimit
	}
	return n
}

// Directives returns the Coraza directives, in order, for the rule files of coraza-coreruleset/v4. Later lines override earlier ones, so the engine line comes
// after the recommended configuration (which sets DetectionOnly) and the CRS variables after the CRS setup.
func (c Config) Directives() ([]string, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	engine := "SecRuleEngine DetectionOnly"
	if c.Mode == ModeEnforce {
		engine = "SecRuleEngine On"
	}
	// Coraza refuses a body that reaches its limit (>=); BodyLimit is the largest body inspected, so Coraza gets one
	// byte more. Inspect refuses anything above BodyLimit before Coraza sees it; this limit is the backstop.
	limit := strconv.Itoa(c.engineLimit() + 1)
	ds := []string{
		"Include @coraza.conf-recommended",
		engine,
		"SecRequestBodyAccess On",
		"SecRequestBodyLimit " + limit,
		"SecRequestBodyInMemoryLimit " + limit,
		"SecRequestBodyLimitAction Reject",
		"SecResponseBodyAccess Off",
		"SecAuditEngine Off",
		"SecDebugLogLevel 0",
		"Include @crs-setup.conf.example",
		fmt.Sprintf(`SecAction "id:18001,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d"`, c.ParanoiaLevel, c.ParanoiaLevel),
		fmt.Sprintf(`SecAction "id:18002,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=4"`, c.InboundThreshold),
		// BK-WAF40: a Range with more than one range, or more than one Range header, is refused. A static file server
		// that answers a multi-range request with a range starting at the end of the file can read past its buffer.
		`SecRule REQUEST_HEADERS:Range|REQUEST_HEADERS:Request-Range "@rx ^\s*bytes\s*=[^,]*," "id:18020,phase:1,t:none,t:lowercase,deny,status:403,log,severity:CRITICAL"`,
		`SecRule &REQUEST_HEADERS:Range "@gt 1" "id:18022,phase:1,t:none,deny,status:403,log,severity:CRITICAL"`,
		// BK-WAF41: an 8.3 short name in the path (a tilde and a digit, after up to three rounds of URL decoding) is
		// refused. It reaches files by a name the backend's own rules do not see, and it fills a file cache with them.
		`SecRule REQUEST_FILENAME "@rx ~[0-9]" "id:18021,phase:1,t:none,t:urlDecodeUni,t:urlDecodeUni,t:urlDecodeUni,deny,status:403,log,severity:CRITICAL"`,
	}
	if len(c.AllowedMethods) > 0 {
		// unless the request's application already has its own list (BK-WAF72);
		// after crs-setup (which only sets the default when the variable is unset) and before the rules read it
		ds = append(ds, fmt.Sprintf(`SecRule &TX:allowed_methods "@eq 0" "id:18003,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=%s'"`, strings.Join(c.AllowedMethods, " ")))
	}
	ds = append(ds, bodyShapeRules...)
	ds = append(ds, "Include @owasp_crs/*.conf")
	// The exclusion is applied once, when the rules load (SecRuleUpdateTargetByTag), not per request with ctl: a
	// per-request ctl walked every CRS rule six times and was a quarter of the CPU (S-0021 §6).
	headers := append(append([]string{}, ProofHeaders...), c.ExtraExcludedHeaders...)
	targets := make([]string, len(headers))
	for i, h := range headers {
		targets[i] = "!REQUEST_HEADERS:" + h
	}
	ds = append(ds, `SecRuleUpdateTargetByTag "OWASP_CRS" "`+strings.Join(targets, "|")+`"`)
	return ds, nil
}
