// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// wsRoute is the text of the WebSocket route of a virtual host block, up to the next route.
func wsRoute(t *testing.T, vh string) string {
	t.Helper()
	i := strings.Index(vh, "# possessio:websocket-route")
	if i < 0 {
		t.Fatalf("no WebSocket route in:\n%s", vh)
	}
	rest := vh[i:]
	if j := strings.Index(rest, "\n                        - match: { prefix: \"/\" }"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// BK-WS01, BK-WS02, BK-WS03, BK-WS04, ST-1300, ST-1301: WEBSOCKET=on enables the upgrade on one route of that
// application only: a bodiless GET with upgrade: websocket, after the early routes and before the catch-all, to its
// own destination with its own breakers, no response deadline, idle 60 s, at most 1 h, its own handshake bucket per
// address, and the WAF asked for headers only with the metadata that tells it so. The other application and the
// connection manager get no upgrade at all.
func TestAppsRenderWebSocketOnlyOnThatApplication(t *testing.T) {
	apps := strings.Replace(twoLimits, "POSSESSIO_APP_1_BODY_LIMIT=8192\n", "POSSESSIO_APP_1_BODY_LIMIT=8192\nPOSSESSIO_APP_1_WEBSOCKET=on\n", 1)
	_, envoy, _ := renderAppsFiles(t, apps)
	if n := strings.Count(envoy, "upgrade_configs"); n != 1 {
		t.Fatalf("upgrade_configs %d times, want 1 (one route, never the connection manager)", n)
	}
	web := vhostBlock(t, envoy, "web")
	r := wsRoute(t, web)
	for _, want := range []string{
		`{ name: ":method", string_match: { exact: GET } }`,
		`{ name: upgrade, string_match: { exact: websocket, ignore_case: true } }`,
		`{ name: content-length, present_match: true, invert_match: true }`,
		`{ name: transfer-encoding, present_match: true, invert_match: true }`,
		"cluster: app_web_ws",
		`host_rewrite_literal: "web.example.com"`,
		"timeout: 0s",
		"idle_timeout: 60s",
		"max_stream_duration: { max_stream_duration: 3600s }",
		"upgrade_configs: [ { upgrade_type: websocket, enabled: true } ]",
		"request_body_mode: NONE",
		"{ key: x-possessio-upgrade, value: websocket }",
		`{ key: x-possessio-body-limit, value: "8192" }`,
		"possessio.l7.limit:",
		"stat_prefix: possessio_ws_handshake",
		"token_bucket: { max_tokens: 10, tokens_per_fill: 1, fill_interval: 1s }",
		"vh_rate_limits: INCLUDE",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("WebSocket route without %q:\n%s", want, r)
		}
	}
	// The handshake goes through the gate too (BK-WS03): the route never turns ext_authz off, so a handshake without a
	// proof is refused like any request of the application.
	if strings.Contains(r, "ext_authz") {
		t.Errorf("WebSocket route touches the gate's ext_authz:\n%s", r)
	}
	// After the early routes (400, 405, 413 first), before the catch-all.
	early := strings.Index(web, "# possessio-l7:end early-routes")
	ws := strings.Index(web, "# possessio:websocket-route")
	all := strings.Index(web, "                        - match: { prefix: \"/\" }\n                          route: { cluster: app_web,")
	if early < 0 || all < 0 || !(early < ws && ws < all) {
		t.Errorf("route order: early-routes end %d, websocket %d, catch-all %d", early, ws, all)
	}
	// The application's HTTP route keeps the default timeouts.
	if strings.Contains(web[all:], "idle_timeout") {
		t.Error("catch-all route got an idle timeout")
	}
	api := vhostBlock(t, envoy, "api")
	if strings.Contains(api, "websocket") || strings.Contains(api, "app_api_ws") {
		t.Errorf("api got WebSocket:\n%s", api)
	}
	// Own destination: the relay of the application (RELAY=observe), breakers of 256.
	i := strings.Index(envoy, "    - name: app_web_ws\n")
	if i < 0 {
		t.Fatal("no destination app_web_ws")
	}
	cl := envoy[i:]
	if j := strings.Index(cl[1:], "\n    - name: "); j >= 0 {
		cl = cl[:j+1]
	}
	for _, want := range []string{"max_connections: 256\n", "max_requests: 256\n", "socket_address: { address: relay-web, port_value: 8080 }"} {
		if !strings.Contains(cl, want) {
			t.Errorf("app_web_ws without %q:\n%s", want, cl)
		}
	}
	if strings.Contains(envoy, "app_api_ws") || strings.Contains(envoy, "allow_connect") {
		t.Error("WebSocket destination for api, or HTTP/2 CONNECT enabled")
	}
	if !strings.Contains(envoy, "stream_idle_timeout: 15s\n") {
		t.Error("connection manager idle timeout changed")
	}
}

// BK-WS05, ST-1302: IDLE_TIMEOUT sets timeout and idle_timeout on the application's route to its destination only.
func TestAppsRenderIdleTimeoutPerApplication(t *testing.T) {
	apps := strings.Replace(twoLimits, "POSSESSIO_APP_2_BODY_LIMIT=262144\n", "POSSESSIO_APP_2_BODY_LIMIT=262144\nPOSSESSIO_APP_2_IDLE_TIMEOUT=45\n", 1)
	_, envoy, _ := renderAppsFiles(t, apps)
	if !strings.Contains(vhostBlock(t, envoy, "api"), `route: { cluster: app_api, host_rewrite_literal: "api.example.com", timeout: 45s, idle_timeout: 45s }`) {
		t.Errorf("api route without 45 s:\n%s", vhostBlock(t, envoy, "api"))
	}
	if strings.Contains(vhostBlock(t, envoy, "web"), "idle_timeout") {
		t.Error("web got an idle timeout")
	}
	if !strings.Contains(envoy, "stream_idle_timeout: 15s\n") || strings.Contains(envoy, "upgrade_configs") {
		t.Error("connection manager changed, or upgrade enabled without WEBSOCKET=on")
	}
}

// BK-WS01, BK-WS05: the options written with their default values render the same files, byte for byte, as an
// apps.env without them (the default is the edge of before).
func TestAppsRenderDefaultsWrittenOutAreTheSame(t *testing.T) {
	g1, e1, r1 := renderAppsFiles(t, twoLimits)
	explicit := strings.Replace(twoLimits, "POSSESSIO_APP_1_BODY_LIMIT=8192\n",
		"POSSESSIO_APP_1_BODY_LIMIT=8192\nPOSSESSIO_APP_1_WEBSOCKET=off\nPOSSESSIO_APP_1_IDLE_TIMEOUT=15\n", 1)
	g2, e2, r2 := renderAppsFiles(t, explicit)
	if g1 != g2 || e1 != e2 || r1 != r2 {
		t.Error("WEBSOCKET=off and IDLE_TIMEOUT=15 changed the rendered files")
	}
}

// BK-WS01, BK-WS05: apps.sh refuses another value with the accepted ones in the message, before writing anything.
func TestAppsRenderRefusesBadWebSocketOrIdleTimeout(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Fatal("sh ausente: o teste roda o apps.sh")
	}
	cases := map[string][]string{}
	for _, v := range []string{"yes", "ON", "1", "true"} {
		cases["POSSESSIO_APP_2_WEBSOCKET="+v] = []string{"on", "off"}
	}
	for _, v := range []string{"4", "61", "0", "015", "30s", "-1", "999"} {
		cases["POSSESSIO_APP_2_IDLE_TIMEOUT="+v] = []string{"5", "60"}
	}
	for line, want := range cases {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "apps.env"), []byte(twoLimits+line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", `sh apps.sh render "$OUT_DIR/apps.env" "$OUT_DIR/gate.json" "$OUT_DIR/envoy.yaml"`)
		cmd.Dir = "../../deploy/container"
		cmd.Env = append(os.Environ(), "OUT_DIR="+dir)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), want[0]) || !strings.Contains(string(out), want[1]) {
			t.Errorf("%s: %v %s", line, err, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "gate.json")); err == nil {
			t.Errorf("%s: gate.json written", line)
		}
	}
}
