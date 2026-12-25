// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var httpFilter = regexp.MustCompile(`(?m)^          - name: (\S+)\s*$`)

// CheckEnvoy checks a rendered Envoy YAML (S-0029): the blocks match Render, and on every listener with the L7
// filters the HTTP filter order is identity, limits, [deceive lookup], WAF, gate, device limits, router, with the
// deceive lookup immediately before the WAF (S-0027).
func CheckEnvoy(text string, normal, paranoia Profile) error {
	blocks, err := Render(normal, paranoia)
	if err != nil {
		return err
	}
	present := RenderedBlocks(text)
	if len(present) == 0 {
		return errors.New("no possessio-l7 block")
	}
	for _, name := range BlockNames {
		if !contains(present, name) {
			return fmt.Errorf("block %s missing", name)
		}
	}
	out, err := ReplaceBlocks(text, blocks)
	if err != nil {
		return err
	}
	if out != text {
		return errors.New("possessio-l7 blocks differ from the rendered profiles: run possessio-l7 render -write")
	}
	for _, l := range strings.Split(text, "\n  - name: ")[1:] {
		var names []string
		h := strings.Index(l, "\n          http_filters:\n")
		if h < 0 {
			continue
		}
		for _, m := range httpFilter.FindAllStringSubmatch(l[h:], -1) {
			names = append(names, m[1])
		}
		if !contains(names, FilterLimit) {
			continue
		}
		want := []string{FilterMaintenance, FilterIdentity, FilterLimit, FilterLimitParanoia, "envoy.filters.http.ext_proc",
			"envoy.filters.http.ext_authz", FilterDeviceLimit, FilterDeviceLimitParanoia, "envoy.filters.http.router"}
		got := names
		if i := index(names, "possessio.deceive_lookup"); i >= 0 {
			if i+1 >= len(names) || names[i+1] != "envoy.filters.http.ext_proc" {
				return errors.New("the deceive lookup must come immediately before the WAF (S-0027)")
			}
			got = append(append([]string{}, names[:i]...), names[i+1:]...)
		}
		// possessio-csp (S-0054), when present, sits between the WAF and the gate: it answers the report endpoint
		// before the gate and sees the backend's response after it.
		if i := index(got, "possessio.csp"); i >= 0 {
			if i == 0 || got[i-1] != "envoy.filters.http.ext_proc" || i+1 >= len(got) || got[i+1] != "envoy.filters.http.ext_authz" {
				return errors.New("possessio.csp must come right after the WAF and right before the gate (S-0054)")
			}
			got = append(append([]string{}, got[:i]...), got[i+1:]...)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			return fmt.Errorf("HTTP filter order %v, want %v (deceive lookup, if any, right before the WAF; possessio.csp, if any, between the WAF and the gate)", names, want)
		}
		w := l[h+strings.Index(l[h:], "- name: envoy.filters.http.ext_proc"):]
		if e := strings.Index(w[1:], "\n          - name: "); e > 0 {
			w = w[:e+1]
		}
		if !strings.Contains(w, "status_on_error: { code: ServiceUnavailable }") {
			return errors.New("the WAF filter must answer 503 on error (status_on_error), so it carries Retry-After")
		}
	}
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if !strings.Contains(t, "descriptor_key: possessio_class") {
			continue
		}
		ok := false
		for _, c := range RouteClasses {
			if t == RouteClassLine(c) {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("route class line %q is not one of %v rendered by RouteClassLine", t, RouteClasses)
		}
	}
	if strings.Contains(text, "admin_layer") {
		return errors.New("no admin runtime layer: a local admin call must not loosen a limit")
	}
	return nil
}

func contains(l []string, s string) bool { return index(l, s) >= 0 }

func index(l []string, s string) int {
	for i, v := range l {
		if v == s {
			return i
		}
	}
	return -1
}
