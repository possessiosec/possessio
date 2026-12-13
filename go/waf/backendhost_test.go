// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// BK-WAF50, ST-758, ST-759: the edge answers only the exact names of each application (never "*", never a wildcard),
// and every route to a protected application rewrites Host to a fixed name, so the value the client sent (another
// case, a port, an internal name) never reaches the backend. Same three configurations as BK-WAF42: the production
// template, what apps.sh writes for each application and the reference config.
func TestBackendHostIsFixed(t *testing.T) {
	files := map[string]string{"apps.sh render": renderApps(t)}
	for _, rel := range []string{"deploy/hardening/mtls/envoy-production.yaml", "deploy/envoy/envoy.yaml"} {
		raw, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", rel)))
		if err != nil {
			t.Fatal(err)
		}
		files[rel] = string(raw)
	}
	for name, s := range files {
		if err := checkBackendHost(s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := checkExactDomains(s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := checkNoH2CUpgrade(s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// apps.sh: the public name by default, POSSESSIO_APP_n_BACKEND_HOST when set.
	got := rewrites(files["apps.sh render"])
	for cluster, want := range map[string]string{"app_web": "web.example.com", "app_api": "api.internal"} {
		if got[cluster] != want {
			t.Errorf("apps.sh: route to %s rewrites Host to %q, want %q", cluster, got[cluster], want)
		}
	}
}

// Each way of letting the client's Host through, or of answering any name, is caught.
func TestBackendHostCheckCatchesDrift(t *testing.T) {
	good := renderApps(t)
	for name, c := range map[string]struct {
		from, to string
		check    func(string) error
	}{
		"no rewrite":        {`route: { cluster: app_api, host_rewrite_literal: "api.internal" }`, `route: { cluster: app_api }`, checkBackendHost},
		"auto rewrite":      {`host_rewrite_literal: "api.internal"`, `auto_host_rewrite: true`, checkBackendHost},
		"rewrite by header": {`host_rewrite_literal: "api.internal"`, `host_rewrite_header: x-host`, checkBackendHost},
		"any name":          {`domains: ["api.example.com", "api.example.com:8443"]`, `domains: ["*"]`, checkExactDomains},
		"suffix wildcard":   {`domains: ["api.example.com", "api.example.com:8443"]`, `domains: ["*.example.com"]`, checkExactDomains},
		"h2c upgrade":       {`http_filters:`, "upgrade_configs: [ { upgrade_type: h2c } ]\n                http_filters:", checkNoH2CUpgrade},
	} {
		if !strings.Contains(good, c.from) {
			t.Fatalf("%s: fixture without %q", name, c.from)
		}
		if c.check(strings.Replace(good, c.from, c.to, 1)) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

var (
	routeToApp = regexp.MustCompile(`\bcluster: (backend|app_[A-Za-z0-9_-]+)\b`)
	literal    = regexp.MustCompile(`host_rewrite_literal: "?([A-Za-z0-9.:-]+)"?`)
	otherHost  = regexp.MustCompile(`auto_host_rewrite|host_rewrite_header|host_rewrite_path_regex`)
	domainsRe  = regexp.MustCompile(`domains: \[([^\]]*)\]`)
)

// routeBlocks returns, per route to a protected application, the route's text: the flow line "route: { cluster: … }",
// or the sibling keys of a block route's "cluster:" key.
func routeBlocks(s string) map[int]string {
	lines := strings.Split(s, "\n")
	out := map[int]string{}
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "#") || !routeToApp.MatchString(l) || strings.Contains(l, "cluster_name") {
			continue
		}
		if strings.Contains(t, "route: {") {
			out[i] = l
			continue
		}
		if !strings.HasPrefix(t, "cluster:") {
			continue
		}
		b := []string{l}
		for j := i - 1; j >= 0 && indent(lines[j]) == indent(l); j-- {
			b = append(b, lines[j])
		}
		for _, m := range lines[i+1:] {
			if strings.TrimSpace(m) != "" && indent(m) < indent(l) {
				break
			}
			b = append(b, m)
		}
		out[i] = strings.Join(b, "\n")
	}
	return out
}

func indent(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }

func checkBackendHost(s string) error {
	rs := routeBlocks(s)
	if len(rs) == 0 {
		return fmt.Errorf("no route to a protected application found")
	}
	for line, r := range rs {
		if m := otherHost.FindString(r); m != "" {
			return fmt.Errorf("line %d: %s lets a Host the client chose reach the application (BK-WAF50)", line+1, m)
		}
		if !literal.MatchString(r) {
			return fmt.Errorf("line %d: route to a protected application without host_rewrite_literal (BK-WAF50)", line+1)
		}
	}
	return nil
}

// rewrites maps each cluster to the Host its route writes.
func rewrites(s string) map[string]string {
	out := map[string]string{}
	for _, r := range routeBlocks(s) {
		c := routeToApp.FindStringSubmatch(r)
		if m := literal.FindStringSubmatch(r); c != nil && m != nil {
			out[c[1]] = m[1]
		}
	}
	return out
}

// checkExactDomains: no wildcard in any virtual host that routes to a protected application. Virtual hosts that only
// answer locally (the health listener) may answer any name.
func checkExactDomains(s string) error {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		m := domainsRe.FindStringSubmatch(l)
		if m == nil || !strings.Contains(m[1], "*") {
			continue
		}
		var vhost []string
		for _, n := range lines[i+1:] {
			if strings.TrimSpace(n) != "" && indent(n) < indent(l) {
				break
			}
			vhost = append(vhost, n)
		}
		if routeToApp.MatchString(strings.Join(vhost, "\n")) {
			return fmt.Errorf("line %d: %s routes any Host to a protected application (BK-WAF50)", i+1, strings.TrimSpace(l))
		}
	}
	return nil
}

// checkNoH2CUpgrade: an HTTP/1.1 client never upgrades to cleartext HTTP/2 through the edge (BK-WAF42); Envoy drops
// the h2c upgrade unless upgrade_configs asks for it.
func checkNoH2CUpgrade(s string) error {
	if regexp.MustCompile(`upgrade_type:\s*"?h2c`).MatchString(s) {
		return fmt.Errorf("upgrade_configs turns on h2c (BK-WAF42)")
	}
	return nil
}

// BK-WAF50: apps.sh check refuses a POSSESSIO_APP_n_BACKEND_HOST that is not one exact name with an optional port
// from 1 to 65535 (a wildcard, "*", a port out of range or with a leading zero, an empty port, a path).
func TestBackendHostValidated(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	const base = `POSSESSIO_APPS=1
POSSESSIO_APP_1_NAME=api
POSSESSIO_APP_1_HOST=api.example.com
POSSESSIO_APP_1_UPSTREAM=https://10.0.0.11:8443
POSSESSIO_APP_1_PREFIX=/api
POSSESSIO_APP_1_MODE=enforce
`
	check := func(v string) error {
		dir := t.TempDir()
		env := filepath.Join(dir, "apps.env")
		if err := os.WriteFile(env, []byte(base+"POSSESSIO_APP_1_BACKEND_HOST="+v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", `sh apps.sh check "$APPS_ENV"`)
		cmd.Dir = "../../deploy/container"
		cmd.Env = append(os.Environ(), "APPS_ENV="+env)
		return cmd.Run()
	}
	for _, v := range []string{"api.internal", "api.internal:8080", "10.0.0.11:65535"} {
		if err := check(v); err != nil {
			t.Errorf("%q refused: %v", v, err)
		}
	}
	for _, v := range []string{"*", "*.example.com", "api.internal:0", "api.internal:65536", "api.internal:99999",
		"api.internal:08080", "api.internal:", "api.internal/x", "-api.internal"} {
		if err := check(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}
