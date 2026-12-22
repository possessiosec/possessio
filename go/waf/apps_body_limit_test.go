// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// renderAppsFiles runs apps.sh render on apps and returns gate.json, envoy.yaml and the relays' compose file.
func renderAppsFiles(t *testing.T, apps string) (gate, envoy, relay string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Fatal("sh ausente: o teste roda o apps.sh")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apps.env"), []byte(apps), 0o600); err != nil {
		t.Fatal(err)
	}
	const script = `sh apps.sh render "$OUT_DIR/apps.env" "$OUT_DIR/gate.json" "$OUT_DIR/envoy.yaml" "" "$OUT_DIR/relay.yaml"`
	cmd := exec.Command("sh", "-c", script)
	cmd.Dir = "../../deploy/container"
	cmd.Env = append(os.Environ(), "OUT_DIR="+dir)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("apps.sh render: %v %s", err, b)
	}
	read := func(name string) string {
		raw, err := fs.ReadFile(os.DirFS(dir), name)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	return read("gate.json"), read("envoy.yaml"), read("relay.yaml")
}

const twoLimits = `POSSESSIO_APPS=2
POSSESSIO_APP_1_NAME=web
POSSESSIO_APP_1_HOST=web.example.com
POSSESSIO_APP_1_UPSTREAM=http://10.0.0.10
POSSESSIO_APP_1_PREFIX=/
POSSESSIO_APP_1_MODE=enforce
POSSESSIO_APP_1_RELAY=observe
POSSESSIO_APP_1_BODY_LIMIT=8192
POSSESSIO_APP_2_NAME=api
POSSESSIO_APP_2_HOST=api.example.com
POSSESSIO_APP_2_UPSTREAM=https://10.0.0.11:8443
POSSESSIO_APP_2_PREFIX=/api
POSSESSIO_APP_2_MODE=enforce
POSSESSIO_APP_2_PLATFORM=php
POSSESSIO_APP_2_RELAY=observe
POSSESSIO_APP_2_BODY_LIMIT=262144
`

// vhostBlock is the text of the virtual host named name, up to the next one.
func vhostBlock(t *testing.T, envoy, name string) string {
	t.Helper()
	i := strings.Index(envoy, "\n                    - name: "+name+"\n")
	if i < 0 {
		t.Fatalf("no virtual host %s", name)
	}
	rest := envoy[i+1:]
	if j := strings.Index(rest[1:], "\n                    - name: "); j >= 0 {
		rest = rest[:j+1]
	}
	if j := strings.Index(rest, "# possessio:routes-end"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// BK-UL01, BK-UL06, ST-1121, ST-1123: two applications with different limits get the same number in every layer: each virtual host
// buffers and cuts at its own limit (content-length start limit+1), sends its whole body to the gate (ext_authz per
// route, no partial body) and its limit to the WAF (stream metadata); the gate route and the relay carry it; the
// listener and the HTTP/2 stream window are the largest limit, and the streams per connection fall with it.
func TestAppsRenderCarriesEachApplicationsLimit(t *testing.T) {
	gate, envoy, relay := renderAppsFiles(t, twoLimits)
	for name, limit := range map[string]string{"web": "8192", "api": "262144"} {
		vh := vhostBlock(t, envoy, name)
		plus := map[string]string{"8192": "8193", "262144": "262145"}[limit]
		for _, want := range []string{
			"per_request_buffer_limit_bytes: " + limit + "\n",
			"range_match: { start: " + plus + ", end: 9223372036854775807 }",
			"with_request_body: { max_request_bytes: " + limit + ", allow_partial_message: false, pack_as_bytes: true }",
			"{ key: x-possessio-body-limit, value: \"" + limit + "\" }",
		} {
			if !strings.Contains(vh, want) {
				t.Errorf("%s: virtual host without %q", name, want)
			}
		}
		if strings.Contains(vh, "start: 65537,") || strings.Contains(vh, "per_request_buffer_limit_bytes: 65536") {
			t.Errorf("%s: virtual host keeps the default limit", name)
		}
		if !regexp.MustCompile(`"id":"` + name + `"[^}]*"bodyLimit":` + limit + `[,}]`).MatchString(gate) {
			t.Errorf("%s: gate route without bodyLimit %s:\n%s", name, limit, gate)
		}
		if !strings.Contains(relay, `"-body-limit", "`+limit+`"`) {
			t.Errorf("%s: relay without -body-limit %s", name, limit)
		}
	}
	for _, want := range []string{"per_connection_buffer_limit_bytes: 262144\n", "initial_stream_window_size: 262144\n", "max_concurrent_streams: 32\n"} {
		if !strings.Contains(envoy, want) {
			t.Errorf("envoy.yaml without %q", want)
		}
	}
	// The upstream connections keep their own buffer.
	if !strings.Contains(envoy, "per_connection_buffer_limit_bytes: 32768") {
		t.Error("upstream buffer changed")
	}
}

// Applications without BODY_LIMIT render exactly as before: no per-route ext_authz, no limit metadata, no bodyLimit
// in the gate, no -body-limit on the relay, and the edge at 64 KiB with 100 streams.
func TestAppsRenderWithoutLimitsKeepsTheDefault(t *testing.T) {
	gate, envoy, relay := renderAppsFiles(t, strings.ReplaceAll(strings.ReplaceAll(twoLimits, "POSSESSIO_APP_1_BODY_LIMIT=8192\n", ""), "POSSESSIO_APP_2_BODY_LIMIT=262144\n", ""))
	for _, bad := range []string{"x-possessio-body-limit", "check_settings", "allow_partial_message: false"} {
		if strings.Contains(envoy, bad) {
			t.Errorf("envoy.yaml with %q", bad)
		}
	}
	if strings.Contains(gate, "bodyLimit") || strings.Contains(relay, "-body-limit") {
		t.Error("limit written without BODY_LIMIT")
	}
	for _, want := range []string{"per_connection_buffer_limit_bytes: 65536\n", "initial_stream_window_size: 65536\n", "max_concurrent_streams: 100\n"} {
		if !strings.Contains(envoy, want) {
			t.Errorf("envoy.yaml without %q", want)
		}
	}
}

// BK-UL02: apps.sh refuses a limit outside 1024..1048576 or not written as plain decimal bytes, with the range in the
// message, before writing anything.
func TestAppsRenderRefusesBadLimit(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Fatal("sh ausente: o teste roda o apps.sh")
	}
	for _, v := range []string{"1023", "1048577", "0", "065536", "64k", "1e6", "-1", "99999999"} {
		dir := t.TempDir()
		apps := strings.Replace(twoLimits, "POSSESSIO_APP_2_BODY_LIMIT=262144", "POSSESSIO_APP_2_BODY_LIMIT="+v, 1)
		if err := os.WriteFile(filepath.Join(dir, "apps.env"), []byte(apps), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", `sh apps.sh render "$OUT_DIR/apps.env" "$OUT_DIR/gate.json" "$OUT_DIR/envoy.yaml"`)
		cmd.Dir = "../../deploy/container"
		cmd.Env = append(os.Environ(), "OUT_DIR="+dir)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "1024") || !strings.Contains(string(out), "1048576") {
			t.Errorf("BODY_LIMIT %q: %v %s", v, err, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "gate.json")); err == nil {
			t.Errorf("BODY_LIMIT %q: gate.json written", v)
		}
	}
}
