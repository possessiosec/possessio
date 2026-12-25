// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// composeUnit is one service of a compose file: its volume lines and its secrets.
type composeUnit struct {
	volumes, secrets []string
}

var (
	composeSecretsList = regexp.MustCompile(`^    secrets:\s*\[([^\]]*)\]`)
	composeSecretItem  = regexp.MustCompile(`^      - ([A-Za-z0-9_.-]+)\s*(#.*)?$`)
	composeTopSecret   = regexp.MustCompile(`^  ([A-Za-z0-9_.-]+):\s*\{\s*file:\s*"?([^"}]+)"?\s*\}`)
)

// composeUnits reads every service of a compose file of the package, with or without volumes, and the top-level
// secrets of the file (name to source).
func composeUnits(t *testing.T, name string) (map[string]*composeUnit, map[string]string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", "deploy", "hardening", "compose", name)))
	if err != nil {
		t.Fatal(err)
	}
	services, top := map[string]*composeUnit{}, map[string]string{}
	section, svc, list := "", "", ""
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case l != "" && l[0] != ' ' && l[0] != '#':
			section, svc, list = strings.TrimSuffix(strings.Fields(l)[0], ":"), "", ""
		case section == "services" && composeService.MatchString(l):
			svc, list = composeService.FindStringSubmatch(l)[1], ""
			services[svc] = &composeUnit{}
		case section == "services" && svc != "" && strings.HasPrefix(l, "    ") && !strings.HasPrefix(l, "     "):
			list = ""
			if m := composeSecretsList.FindStringSubmatch(l); m != nil {
				for _, s := range strings.Split(m[1], ",") {
					services[svc].secrets = append(services[svc].secrets, strings.TrimSpace(s))
				}
			} else if strings.HasPrefix(l, "    volumes:") || strings.HasPrefix(l, "    secrets:") {
				list = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(l), ":"))
			}
		case list == "volumes" && composeVolume.MatchString(l):
			services[svc].volumes = append(services[svc].volumes, composeVolume.FindStringSubmatch(l)[1])
		case list == "secrets" && composeSecretItem.MatchString(l):
			services[svc].secrets = append(services[svc].secrets, composeSecretItem.FindStringSubmatch(l)[1])
		case section == "secrets" && composeTopSecret.MatchString(l):
			m := composeTopSecret.FindStringSubmatch(l)
			top[m[1]] = m[2]
		}
	}
	return services, top
}

// Point 3 of the review (ST-1260, BK-CD83): the operator's private key, which
// guard.sh keeps as $SEC/guard-operator.key, enters no container of
// compose.production.yaml or compose.enroll.yaml: no service mounts the
// secrets folder, a file of it under that name, or has it as a secret. The
// contracts folder, which holds only the public key, is mounted read-only and
// only in the gate and the console.
func TestOperatorKeyIsInNoContainer(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "deploy", "container", "guard.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "\nKEY=$SEC/guard-operator.key\n") {
		t.Fatal("guard.sh no longer keeps the key as $SEC/guard-operator.key: this test looks for the wrong name")
	}
	// the secrets folder by its variable, its default, its place in the wizard (/etc/possessio/secrets), or the whole
	// configuration folder that holds it
	forbidden := func(s string) bool {
		return strings.Contains(s, "SECRETS_DIR") || strings.Contains(s, "possessio-secrets") || strings.Contains(s, "guard-operator") ||
			strings.Contains(s, "/secrets") || s == "/etc/possessio" || strings.HasPrefix(s, "${POSSESSIO_CONFIG_DIR") && strings.HasSuffix(s, "}")
	}
	want := map[string][]string{
		"compose.production.yaml": {"collector", "console", "csp", "csp-auto", "egress", "envoy", "gate", "history", "postgres", "redis", "telemetry", "waf"},
		"compose.enroll.yaml":     {"collector", "console"},
	}
	guardMounts := map[string][]string{}
	for file, names := range want {
		services, top := composeUnits(t, file)
		got := make([]string, 0, len(services))
		for n := range services {
			got = append(got, n)
		}
		sort.Strings(got)
		if strings.Join(got, " ") != strings.Join(names, " ") {
			t.Errorf("%s: services %v, the test knows %v: review the new one and add it here", file, got, names)
		}
		for name, src := range top {
			if strings.Contains(src, "guard-operator") || strings.HasSuffix(src, "/") || strings.HasSuffix(src, "}") {
				t.Errorf("%s: secret %s comes from %s", file, name, src)
			}
		}
		for svc, u := range services {
			for _, s := range u.secrets {
				if strings.Contains(s, "guard") || strings.Contains(top[s], "guard-operator") {
					t.Errorf("%s: %s has the secret %s", file, svc, s)
				}
			}
			for _, v := range u.volumes {
				m := composeMount{file, svc, v}
				host, target, opts := m.split()
				if forbidden(host) || strings.HasPrefix(target, "/run/secrets") {
					t.Errorf("%s: %s mounts %s", file, svc, v)
				}
				if strings.HasSuffix(host, "}/guard") || target == "/etc/possessio/guard" {
					guardMounts[file] = append(guardMounts[file], svc)
					if opts != "ro" || target != "/etc/possessio/guard" {
						t.Errorf("%s: %s mounts the contracts folder as %s", file, svc, v)
					}
				}
			}
		}
	}
	sort.Strings(guardMounts["compose.production.yaml"])
	if strings.Join(guardMounts["compose.production.yaml"], " ") != "console gate" || len(guardMounts["compose.enroll.yaml"]) != 0 {
		t.Errorf("the contracts folder is mounted in %v", guardMounts)
	}
	// every other compose file of the package: no mount of the secrets folder either
	for _, m := range composeMounts(t) {
		if host, _, _ := m.split(); forbidden(host) {
			t.Errorf("%s: %s mounts %s", m.file, m.service, m.line)
		}
	}
}
