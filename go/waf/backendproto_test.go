// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// BK-WAF42, ST-722: Envoy talks to a protected application in HTTP/1.1 only, whatever the client spoke. Some servers have flaws
// only in their HTTP/2 or HTTP/3 code (a multi-range request answered with a part read past the buffer), so the
// backend is reached only through the HTTP/1.1 code path of its server. Only Possessio's own clusters (the gate, the
// WAF and the other possessio_* services) use HTTP/2. This is the drift check for the production template, the
// configuration apps.sh writes for each application (the installer's wizard calls it), the CLI's golden outputs and the
// reference config.
func TestProtectedBackendsStayOnHTTP11(t *testing.T) {
	files := map[string]string{}
	for _, rel := range []string{"deploy/hardening/mtls/envoy-production.yaml", "deploy/envoy/envoy.yaml"} {
		raw, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", rel)))
		if err != nil {
			t.Fatal(err)
		}
		files[rel] = string(raw)
	}
	files["apps.sh render"] = renderApps(t)
	// The CLI's golden outputs: what it writes for each edge layout.
	golden, err := filepath.Glob(filepath.Join("..", "..", "java", "cli", "src", "test", "resources", "edge", "golden", "*", "*.yaml"))
	if err != nil || len(golden) == 0 {
		t.Fatalf("no CLI golden outputs: %v", err)
	}
	for _, g := range golden {
		raw, err := os.ReadFile(filepath.Clean(g))
		if err != nil {
			t.Fatal(err)
		}
		files[g] = string(raw)
	}
	for name, s := range files {
		cs := clusters(s)
		if len(cs) == 0 {
			t.Fatalf("%s: no clusters found", name)
		}
		if err := checkBackendProtocols(cs); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The gate and the WAF stay on HTTP/2 (gRPC).
	cs := clusters(files["deploy/hardening/mtls/envoy-production.yaml"])
	for _, n := range []string{"possessio_gate", "possessio_waf"} {
		if !strings.Contains(cs[n], "http2_protocol_options") {
			t.Errorf("cluster %s must stay on HTTP/2", n)
		}
	}
	apps := clusters(files["apps.sh render"])
	if _, ok := apps["app_web"]; !ok {
		t.Fatalf("apps.sh did not write app_web: %v", keys(apps))
	}
	if _, ok := apps["app_api"]; !ok {
		t.Fatalf("apps.sh did not write app_api: %v", keys(apps))
	}
}

// Each way of turning on HTTP/2 or HTTP/3 towards a backend is caught.
func TestBackendProtocolCheckCatchesHTTP2(t *testing.T) {
	good := clusters(renderApps(t))
	if err := checkBackendProtocols(good); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	for name, add := range map[string]string{
		"explicit h2":         "      typed_extension_protocol_options:\n        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:\n          \"@type\": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions\n          explicit_http_config: { http2_protocol_options: {} }\n",
		"explicit h3":         "      typed_extension_protocol_options:\n        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:\n          \"@type\": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions\n          explicit_http_config: { http3_protocol_options: {} }\n",
		"auto (ALPN)":         "      typed_extension_protocol_options:\n        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:\n          \"@type\": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions\n          auto_config: { http2_protocol_options: {} }\n",
		"downstream protocol": "      typed_extension_protocol_options:\n        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:\n          \"@type\": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions\n          use_downstream_protocol_config: { http2_protocol_options: {} }\n",
		"legacy field":        "      http2_protocol_options: {}\n",
		"legacy selection":    "      protocol_selection: USE_DOWNSTREAM_PROTOCOL\n",
		"ALPN h2 in TLS":      "      # tls\n          common_tls_context: { alpn_protocols: [ \"h2\", \"http/1.1\" ] }\n",
	} {
		bad := map[string]string{}
		for k, v := range good {
			bad[k] = v
		}
		bad["app_api"] += add
		if checkBackendProtocols(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

var h2Markers = regexp.MustCompile(`http2_protocol_options|http3_protocol_options|auto_config|use_downstream_protocol_config|USE_DOWNSTREAM_PROTOCOL|alpn_protocols|"h2"|\bh2\b|\bh3\b`)

func checkBackendProtocols(cs map[string]string) error {
	for name, body := range cs {
		if strings.HasPrefix(name, "possessio_") {
			continue
		}
		if m := h2Markers.FindString(body); m != "" {
			return fmt.Errorf("cluster %s turns on HTTP/2 or HTTP/3 towards the backend (%s); it must stay on HTTP/1.1 (BK-WAF42)", name, m)
		}
	}
	return nil
}

var clusterItem = regexp.MustCompile(`^(\s*)- name: ([A-Za-z0-9_.-]+)\s*$`)

// clusters splits the static clusters list of an Envoy YAML by name. Comments are dropped.
func clusters(s string) map[string]string {
	out := map[string]string{}
	lines := strings.Split(s, "\n")
	start, base := -1, ""
	for i, l := range lines {
		if strings.TrimSpace(l) == "clusters:" {
			start, base = i+1, l[:len(l)-len(strings.TrimLeft(l, " "))]
			break
		}
	}
	if start < 0 {
		return out
	}
	item, cur := "", ""
	for _, l := range lines[start:] {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		ind := l[:len(l)-len(strings.TrimLeft(l, " "))]
		if len(ind) <= len(base) && !strings.HasPrefix(t, "- ") {
			break
		}
		if m := clusterItem.FindStringSubmatch(l); m != nil && (item == "" || m[1] == item) {
			item, cur = m[1], m[2]
			continue
		}
		if cur != "" {
			out[cur] += l + "\n"
		}
	}
	return out
}

func keys(m map[string]string) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

// renderApps runs apps.sh render over two applications, one over http and one over https.
func renderApps(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	env := filepath.Join(dir, "apps.env")
	const apps = `POSSESSIO_APPS=2
POSSESSIO_APP_1_NAME=web
POSSESSIO_APP_1_HOST=web.example.com
POSSESSIO_APP_1_UPSTREAM=http://10.0.0.10
POSSESSIO_APP_1_PREFIX=/
POSSESSIO_APP_1_MODE=monitor
POSSESSIO_APP_1_OWNER=sec@example.com
POSSESSIO_APP_1_SET_AT=2026-12-01T00:00:00Z
POSSESSIO_APP_1_EXPIRES=2026-12-15T00:00:00Z
POSSESSIO_APP_2_NAME=api
POSSESSIO_APP_2_HOST=api.example.com
POSSESSIO_APP_2_UPSTREAM=https://10.0.0.11:8443
POSSESSIO_APP_2_BACKEND_HOST=api.internal
POSSESSIO_APP_2_PREFIX=/api
POSSESSIO_APP_2_MODE=enforce
`
	if err := os.WriteFile(env, []byte(apps), 0o600); err != nil {
		t.Fatal(err)
	}
	// Script fixo e caminhos pelo ambiente (o mesmo jeito de go/keys/softkms_test.go): nada variável na linha de comando.
	const script = `sh apps.sh render "$APPS_ENV" "$OUT_DIR/gate.json" "$OUT_DIR/envoy.yaml"`
	cmd := exec.Command("sh", "-c", script)
	cmd.Dir = "../../deploy/container"
	cmd.Env = append(os.Environ(), "APPS_ENV="+env, "OUT_DIR="+dir)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("apps.sh render: %v %s", err, b)
	}
	raw, err := fs.ReadFile(os.DirFS(dir), "envoy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
