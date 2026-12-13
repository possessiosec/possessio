// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/waf"
)

// EnvoyFiles are the configurations that carry the rendered L7 blocks. Each also passes `envoy --mode validate`
// (deploy/lab/l7/validate.sh).
var EnvoyFiles = []string{
	"deploy/envoy/envoy.yaml",
	"go/waf/testdata/envoy-deceive-lookup.yaml",
	"deploy/lab/l7/envoy-l7.yaml",
}

func read(t *testing.T, rel string) string {
	t.Helper()
	// os.Root: a leitura fica presa à raiz do repositório (gosec G304).
	repo, err := os.OpenRoot(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	raw, err := repo.ReadFile(rel)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Drift check: hand edits of the YAML must go through the profiles (possessio-l7 render -write).
func TestEnvoyConfigsCarryTheRenderedLimitsInOrder(t *testing.T) {
	for _, rel := range EnvoyFiles {
		if err := CheckEnvoy(read(t, rel), Reference(Normal), Reference(Paranoia)); err != nil {
			t.Errorf("%s: %v", rel, err)
		}
	}
}

func TestCheckEnvoyRefusesDriftAndBadOrder(t *testing.T) {
	good := read(t, "go/waf/testdata/envoy-deceive-lookup.yaml")
	n := Reference(Normal)
	pre := good[strings.Index(good, "          # possessio-l7:begin pre-auth"):strings.Index(good, "          # possessio-l7:end pre-auth")]
	lookup := good[strings.Index(good, "          - name: possessio.deceive_lookup"):strings.Index(good, "          - name: envoy.filters.http.ext_proc")]
	for name, bad := range map[string]string{
		"bucket edited by hand": strings.Replace(good, bucket(n.PerIP), "{ max_tokens: 999999, tokens_per_fill: 999999, fill_interval: 1s }", 1),
		"limits after the lookup": strings.Replace(strings.Replace(good, pre, "", 1),
			"          - name: envoy.filters.http.ext_proc", pre+"          - name: envoy.filters.http.ext_proc", 1),
		"lookup before the limits": strings.Replace(strings.Replace(good, lookup, "", 1),
			"          # possessio-l7:begin pre-auth", lookup+"          # possessio-l7:begin pre-auth", 1),
		"admin layer":          good + "\n# admin_layer: {}\n",
		"WAF error is not 503": strings.Replace(good, "status_on_error: { code: ServiceUnavailable }", "", 1),
		"block removed":        strings.Replace(good, "# possessio-l7:begin overload", "# overload", 1),
		"paranoia disabled":    strings.Replace(good, "- name: "+FilterLimitParanoia+"\n", "- name: possessio.l7.other\n", 1),
	} {
		if bad == good {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if CheckEnvoy(bad, Reference(Normal), Reference(Paranoia)) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckEnvoyPlacesTheCSPFilterBetweenWAFAndGate(t *testing.T) {
	good := read(t, "deploy/envoy/envoy.yaml")
	if !strings.Contains(good, "- name: possessio.csp\n") {
		t.Fatal("reference config carries possessio-csp (S-0054)")
	}
	if err := CheckEnvoy(good, Reference(Normal), Reference(Paranoia)); err != nil {
		t.Fatal(err)
	}
	csp := good[strings.Index(good, "          - name: possessio.csp\n"):strings.Index(good, "          - name: envoy.filters.http.ext_authz\n")]
	afterGate := strings.Replace(strings.Replace(good, csp, "", 1), "          # possessio-l7:begin post-auth", csp+"          # possessio-l7:begin post-auth", 1)
	if afterGate == good || CheckEnvoy(afterGate, Reference(Normal), Reference(Paranoia)) == nil {
		t.Fatal("possessio.csp after the gate accepted")
	}
}

func TestCheckEnvoyRefusesAnUnknownRouteClass(t *testing.T) {
	good := read(t, "deploy/envoy/envoy.yaml")
	bad := strings.Replace(good, "descriptor_value: sensitive }", "descriptor_value: vip }", 1)
	if bad == good || CheckEnvoy(bad, Reference(Normal), Reference(Paranoia)) == nil {
		t.Fatal("unknown route class accepted")
	}
}

// The declared-body ceiling before the WAF is the WAF's own body limit (BK-WAF15): larger bodies would be refused by
// the WAF anyway, so Envoy refuses them before buffering.
func TestBodyLimitIsTheWAFBodyLimit(t *testing.T) {
	if BodyLimit != waf.Default(waf.ModeEnforce).BodyLimit {
		t.Fatalf("BodyLimit %d, WAF %d", BodyLimit, waf.Default(waf.ModeEnforce).BodyLimit)
	}
}
