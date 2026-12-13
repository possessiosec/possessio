// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The reference and lab Envoy configurations put possessio-waf before the gate and fail closed (BK-WAF10..WAF13).
// This is the drift check for hand edits of the YAML.
func TestEnvoyConfigsPutTheWAFBeforeTheGate(t *testing.T) {
	for _, rel := range []string{"deploy/envoy/envoy.yaml", "deploy/lab/envoy-lab.yaml", "deploy/lab/bench/envoy-bench.yaml"} {
		raw, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", rel)))
		if err != nil {
			t.Fatal(err)
		}
		if err := checkEnvoy(string(raw)); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
	}
}

// S-0027: with a deceive lookup, it is the only filter before the WAF and the only one that may fail open, and the
// zone route skips the WAF and the gate. The fixture passes `envoy --mode validate` and the layout is the DVWA lab's.
func TestEnvoyDeceiveLookupComesBeforeTheWAF(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "envoy-deceive-lookup.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	good := string(raw)
	if err := checkEnvoy(good); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	lookup := good[strings.Index(good, "          - name: possessio.deceive_lookup"):strings.Index(good, "          - name: envoy.filters.http.ext_proc")]
	afterWAF := strings.Replace(strings.Replace(good, lookup, "", 1), "          - name: envoy.filters.http.router", lookup+"          - name: envoy.filters.http.router", 1)
	for name, bad := range map[string]string{
		"lookup after the WAF":       afterWAF,
		"zone route keeps the WAF":   inZoneRoute(good, "ExtProcPerRoute\n                    disabled: true", "ExtProcPerRoute\n                    disabled: false"),
		"zone route keeps the gate":  inZoneRoute(good, "ExtAuthzPerRoute\n                    disabled: true", "ExtAuthzPerRoute\n                    disabled: false"),
		"divert header not internal": strings.Replace(good, "internal_only_headers: [ possessio-deceive-divert ]", "", 1),
		"WAF fails open":             strings.Replace(good, "failure_mode_allow: false\n              status_on_error", "failure_mode_allow: true\n              status_on_error", 1),
		"gate fails open":            strings.Replace(good, "failure_mode_allow: false\n              clear_route_cache", "failure_mode_allow: true\n              clear_route_cache", 1),
	} {
		if bad == good {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if checkEnvoy(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// inZoneRoute replaces the first occurrence of old after the zone route's cluster: the early refusal routes of S-0029
// also disable the WAF and the gate, and must not hide a mutation of the zone route.
func inZoneRoute(s, old, repl string) string {
	i := strings.Index(s, "cluster: possessio_deceive_zone, timeout")
	if i < 0 {
		return s
	}
	return s[:i] + strings.Replace(s[i:], old, repl, 1)
}

func checkEnvoy(s string) error {
	if !strings.Contains(s, "name: envoy.filters.http.ext_proc") {
		return errors.New("no possessio-waf filter")
	}
	for _, l := range strings.Split(s, "\n  - name: ")[1:] {
		waf := strings.Index(l, "name: envoy.filters.http.ext_proc")
		authz := strings.Index(l, "name: envoy.filters.http.ext_authz")
		lookup := strings.Index(l, "name: possessio.deceive_lookup")
		if waf >= 0 && authz >= 0 && waf > authz {
			return errors.New("the WAF must come before ext_authz")
		}
		if lookup >= 0 && (waf < 0 || lookup > waf) {
			return errors.New("the deceive lookup must come before the WAF (S-0027)")
		}
		failOpen := l
		if lookup >= 0 {
			f := l[lookup:]
			if e := strings.Index(f, "\n          - name: "); e > 0 {
				f = f[:e]
			}
			failOpen = strings.Replace(l, f, "", 1)
			internal := ""
			if i := strings.Index(l, "internal_only_headers: ["); i >= 0 {
				internal = l[i : i+strings.Index(l[i:], "]")]
			}
			for _, r := range strings.Split(l, "\n              - match: ")[1:] {
				if !strings.Contains(r, "cluster: possessio_deceive_zone") {
					continue
				}
				h := strings.Index(r, "headers: [ { name: ")
				if h < 0 {
					return errors.New("the zone route must match the divert header")
				}
				name := strings.TrimSpace(strings.SplitN(r[h+len("headers: [ { name: "):], ",", 2)[0])
				if !strings.Contains(internal, " "+name) {
					return fmt.Errorf("the divert header %q must be internal only (BK-WAF18)", name)
				}
				if !strings.Contains(r, "ExtProcPerRoute\n                    disabled: true") ||
					!strings.Contains(r, "ExtAuthzPerRoute\n                    disabled: true") {
					return errors.New("the zone route must disable the WAF and the gate (BK-WAF18)")
				}
			}
		}
		if strings.Contains(failOpen, "failure_mode_allow: true") {
			return errors.New("nothing in front of the backend may fail open")
		}
		if waf < 0 {
			continue
		}
		f := l[waf:]
		if e := strings.Index(f, "\n          - name: "); e > 0 {
			f = f[:e]
		}
		for _, must := range []string{
			"cluster_name: possessio_waf",
			"failure_mode_allow: false",
			"allow_mode_override: false",
			"mutation_rules: { disallow_all: true }",
			"request_header_mode: SEND",
			"request_body_mode: BUFFERED",
		} {
			if !strings.Contains(f, must) {
				return fmt.Errorf("possessio-waf filter without %q", must)
			}
		}
		if !strings.Contains(l, "preserve_external_request_id: false") {
			return errors.New("a listener with the WAF must not accept an external x-request-id")
		}
	}
	return nil
}

// RuleSetVersion must name the engine and CRS versions pinned in go.mod, or a dependency bump would not restart the
// monitor clock (BK-WAF17, BK-WAF36).
func TestRuleSetVersionMatchesGoMod(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	mod := string(raw)
	parts := strings.Split(RuleSetVersion, "+")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "coraza-") || !strings.HasPrefix(parts[1], "crs-") {
		t.Fatalf("RuleSetVersion %q must be coraza-X+crs-Y+possessio-N", RuleSetVersion)
	}
	for _, want := range []string{
		"github.com/corazawaf/coraza/v3 v" + strings.TrimPrefix(parts[0], "coraza-"),
		"github.com/corazawaf/coraza-coreruleset/v4 v" + strings.TrimPrefix(parts[1], "crs-"),
	} {
		if !strings.Contains(mod, want) {
			t.Fatalf("go.mod does not pin %q", want)
		}
	}
}
