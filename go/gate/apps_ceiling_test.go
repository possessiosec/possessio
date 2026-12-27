// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ceilingAppsEnv is apps.env with n applications: every third one in monitor with platform, body limit and Host of
// its own over https, every third one in enforce without relay, the rest in enforce with the relay.
func ceilingAppsEnv(n int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "POSSESSIO_APPS=%d\n", n)
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_NAME=app%d\nPOSSESSIO_APP_%d_HOST=app%d.example.com\nPOSSESSIO_APP_%d_PREFIX=/\n", i, i, i, i, i)
		switch i % 3 {
		case 0:
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_UPSTREAM=https://10.1.%d.%d\nPOSSESSIO_APP_%d_MODE=monitor\nPOSSESSIO_APP_%d_OWNER=sec@example.com\n"+
				"POSSESSIO_APP_%d_SET_AT=2026-12-01T00:00:00Z\nPOSSESSIO_APP_%d_EXPIRES=2026-12-15T00:00:00Z\nPOSSESSIO_APP_%d_PLATFORM=php\n"+
				"POSSESSIO_APP_%d_BODY_LIMIT=8192\nPOSSESSIO_APP_%d_BACKEND_HOST=int%d.example.com:8443\n", i, i/200, i%200+1, i, i, i, i, i, i, i, i)
		case 1:
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_UPSTREAM=http://10.0.%d.%d:8080\nPOSSESSIO_APP_%d_MODE=enforce\nPOSSESSIO_APP_%d_RELAY=off\n", i, i/200, i%200+1, i, i)
		default:
			fmt.Fprintf(&b, "POSSESSIO_APP_%d_UPSTREAM=http://10.0.%d.%d:8080\nPOSSESSIO_APP_%d_MODE=enforce\n", i, i/200, i%200+1, i)
		}
	}
	return b.String()
}

// renderCeiling runs apps.sh render on text; it returns the output and the files ("" when not written).
func renderCeiling(t testing.TB, text string) (out, gate, envoy, relay string, err error) {
	t.Helper()
	if _, lerr := exec.LookPath("sh"); lerr != nil {
		t.Fatal("sh ausente: o teste roda o apps.sh")
	}
	dir := t.TempDir()
	if werr := os.WriteFile(filepath.Join(dir, "apps.env"), []byte(text), 0o600); werr != nil {
		t.Fatal(werr)
	}
	cmd := exec.Command("sh", "-c", `sh apps.sh render "$OUT_DIR/apps.env" "$OUT_DIR/gate.json" "$OUT_DIR/envoy.yaml" "" "$OUT_DIR/relay.yaml"`)
	cmd.Dir = "../../deploy/container"
	cmd.Env = append(os.Environ(), "OUT_DIR="+dir)
	b, err := cmd.CombinedOutput()
	read := func(name string) string {
		raw, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, name)))
		return string(raw)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "envoy.yaml.*"))
	if len(left) != 0 {
		t.Fatalf("apps.sh left files behind: %v", left)
	}
	return string(b), read("gate.json"), read("envoy.yaml"), read("relay.yaml"), err
}

// BK-CD92: 10, 99 and 128 applications render; the gate loads every route; gate.json lists them in apps.env order (app2 before app10,
// app99 before app100); the edge has one virtual host and one destination per application, in the same order, and
// one relay per application that has it. The edge of 128 applications passes 128 KiB, the most one environment
// variable holds on Linux: apps.sh hands the virtual hosts to awk through a file.
func TestAppsCeilingRenderAndLoad(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	vhRe := regexp.MustCompile(`(?m)^ {20}- name: (app[0-9]+)$`)
	clRe := regexp.MustCompile(`(?m)^ {4}- name: app_(app[0-9]+)$`)
	idRe := regexp.MustCompile(`\{"id":"(app[0-9]+)"`)
	for _, n := range []int{10, 99, 128} {
		out, gate, envoy, relay, err := renderCeiling(t, ceilingAppsEnv(n))
		if err != nil {
			t.Fatalf("%d applications: %v %s", n, err, out)
		}
		cfg, err := ParseConfig(gate, now, nil)
		if err != nil {
			t.Fatalf("%d applications: the gate refuses gate.json: %v", n, err)
		}
		if len(cfg.Routes) != n {
			t.Fatalf("%d applications: %d routes", n, len(cfg.Routes))
		}
		loaded := map[string]bool{}
		for _, r := range cfg.Routes {
			loaded[r.ID] = true
		}
		ids := idRe.FindAllStringSubmatch(gate, -1)
		vh, cl := vhRe.FindAllStringSubmatch(envoy, -1), clRe.FindAllStringSubmatch(envoy, -1)
		if len(vh) != n || len(cl) != n {
			t.Fatalf("%d applications: %d virtual hosts, %d destinations", n, len(vh), len(cl))
		}
		for i := range n {
			want := fmt.Sprintf("app%d", i+1)
			if !loaded[want] || len(ids) != n || ids[i][1] != want || vh[i][1] != want || cl[i][1] != want {
				t.Fatalf("%d applications: position %d is route %s (loaded %v), virtual host %s, destination %s", n, i+1, ids[i][1], loaded[want], vh[i][1], cl[i][1])
			}
		}
		relays := strings.Count(relay, "\n  relay-app")
		if want := n - (n+2)/3; relays != want {
			t.Fatalf("%d applications: %d relays, want %d", n, relays, want)
		}
		if n == 128 && len(envoy) <= 128<<10 {
			t.Fatalf("edge of %d bytes: the test must pass 128 KiB", len(envoy))
		}
		if !strings.Contains(envoy, "# possessio:backends-end") || !strings.Contains(envoy, "# possessio:routes-end") {
			t.Fatalf("%d applications: markers lost", n)
		}
	}
}

// BK-CD92: 129 applications, or a key above the ceiling, are refused with the ceiling in the message, before anything
// is written.
func TestAppsCeilingRenderRefuses(t *testing.T) {
	text := ceilingAppsEnv(128)
	for name, tc := range map[string]struct{ text, want string }{
		"129 applications": {ceilingAppsEnv(129), "teto de 128"},
		"count 129":        {strings.Replace(text, "POSSESSIO_APPS=128\n", "POSSESSIO_APPS=129\n", 1), "de 1 a 128"},
		"count 0128":       {strings.Replace(text, "POSSESSIO_APPS=128\n", "POSSESSIO_APPS=0128\n", 1), "de 1 a 128"},
		"key 1000":         {text + "POSSESSIO_APP_1000_NAME=x\n", "chave desconhecida"},
		"key 010":          {text + "POSSESSIO_APP_010_NAME=x\n", "chave desconhecida"},
	} {
		out, gate, envoy, _, err := renderCeiling(t, tc.text)
		if err == nil || !strings.Contains(out, tc.want) {
			t.Errorf("%s: %v %s", name, err, out)
		}
		if gate != "" || envoy != "" {
			t.Errorf("%s: files written", name)
		}
	}
}

// BK-CD92: what the gate pays to load the routes of n applications (go test -run '^$' -bench AppsCeilingParse
// -benchmem ./gate/): time and memory of ParseConfig on the gate.json apps.sh writes. Numbers in
// deploy/lab/apps-ceiling.
func BenchmarkAppsCeilingParse(b *testing.B) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for _, n := range []int{10, 50, 100, 128} {
		out, gate, _, _, err := renderCeiling(b, ceilingAppsEnv(n))
		if err != nil {
			b.Fatalf("%d: %v %s", n, err, out)
		}
		b.Run(fmt.Sprintf("apps=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ParseConfig(gate, now, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
