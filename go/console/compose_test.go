// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/sha256"
	"encoding/hex"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// composeMount is one volume line of a compose file of the package.
type composeMount struct {
	file, service, line string
}

var (
	composeService = regexp.MustCompile(`^  ([A-Za-z0-9_.-]+):\s*(#.*)?$`)
	composeVolume  = regexp.MustCompile(`^\s+- (\S+:\S+)\s*(#.*)?$`)
)

// split returns the host side, the container side and the options of the mount; a colon inside ${...} is not a separator.
func (m composeMount) split() (host, target, opts string) {
	var parts []string
	depth, start := 0, 0
	for i, c := range m.line {
		switch {
		case c == '{':
			depth++
		case c == '}':
			depth--
		case c == ':' && depth == 0:
			parts = append(parts, m.line[start:i])
			start = i + 1
		}
	}
	parts = append(parts, m.line[start:], "", "")
	return parts[0], parts[1], parts[2]
}

// composeMounts lists the volume lines of every compose file under deploy/, with the service each one is in.
func composeMounts(t *testing.T) []composeMount {
	t.Helper()
	var out []composeMount
	deploy := os.DirFS(filepath.Join("..", "..", "deploy"))
	err := fs.WalkDir(deploy, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(d.Name(), "compose") || !strings.HasSuffix(d.Name(), ".yaml") {
			return err
		}
		b, err := fs.ReadFile(deploy, p)
		if err != nil {
			return err
		}
		inServices, svc := false, ""
		for _, l := range strings.Split(string(b), "\n") {
			switch {
			case strings.HasPrefix(l, "services:"):
				inServices = true
			case l != "" && l[0] != ' ' && l[0] != '#':
				inServices, svc = false, ""
			case inServices && composeService.MatchString(l):
				svc = composeService.FindStringSubmatch(l)[1]
			case svc != "" && composeVolume.MatchString(l):
				out = append(out, composeMount{"deploy/" + p, svc, composeVolume.FindStringSubmatch(l)[1]})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("no compose volumes found under deploy/")
	}
	return out
}

// ST-1194: the console's state directory (operators, sessions.json) is mounted
// in the console container only: no other container of the package can read
// the session hashes or plant a sessions.json.
func TestConsoleStateDirIsNotShared(t *testing.T) {
	found := 0
	for _, m := range composeMounts(t) {
		host, target, _ := m.split()
		if !strings.HasSuffix(host, "}/console") && target != "/var/lib/possessio-console" {
			continue
		}
		if m.service != "console" {
			t.Errorf("%s: service %s mounts the console state: %s", m.file, m.service, m.line)
			continue
		}
		found++
	}
	if found == 0 {
		t.Fatal("the console state mount was not found")
	}
}

// ST-1195: the console gets no power to apply. What the gate, the edge and the
// WAF read (apps.env, the gate configuration, the WAF mode file) is mounted
// read-only in the console, or not at all, and no file of the package can
// start a program.
func TestConsoleCannotApply(t *testing.T) {
	for _, m := range composeMounts(t) {
		if m.service != "console" {
			continue
		}
		_, target, opts := m.split()
		switch target {
		case "/etc/possessio/apps.env", "/etc/possessio/possessio-gate.json", "/etc/possessio/possessio-waf.json", "/etc/possessio/envoy.yaml":
			if opts != "ro" {
				t.Errorf("%s: the console mounts %s writable: %s", m.file, target, m.line)
			}
		}
		if strings.HasSuffix(m.line, ":/etc/possessio") || strings.Contains(m.line, "docker.sock") {
			t.Errorf("%s: the console mounts %s", m.file, m.line)
		}
	}
	files := 0
	for _, dir := range []string{".", "collectorlog", "traffic"} {
		names, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			files++
			for _, im := range f.Imports {
				if path, _ := strconv.Unquote(im.Path.Value); path == "os/exec" || path == "syscall" || path == "plugin" {
					t.Errorf("%s imports %s", name, path)
				}
			}
		}
	}
	if files < 10 {
		t.Fatalf("only %d source files read", files)
	}
}

// BK-CO39: the bundle's public trust file reaches the console only, read-only, from its own folder (never the sync
// configuration, the gate's key or the whole /etc/possessio), and the console is told where it is in every compose
// file that starts it. What the folder holds is only public keys: possessio-gate sync-trust writes it
// (TestSyncTrustWritesOnlyPublic) and the console refuses a "d" in it (TestBundleVerifiedByConsole).
func TestConsoleSyncTrustMount(t *testing.T) {
	const target = "/etc/possessio/sync-trust"
	found := 0
	for _, m := range composeMounts(t) {
		host, tgt, opts := m.split()
		if tgt != target && !strings.Contains(host, "sync-trust") {
			continue
		}
		switch {
		case m.service != "console":
			t.Errorf("%s: service %s mounts the sync trust: %s", m.file, m.service, m.line)
		case tgt != target || opts != "ro" || host != "${POSSESSIO_CONFIG_DIR:-/etc/possessio}/sync-trust":
			t.Errorf("%s: the console mounts the sync trust as %s", m.file, m.line)
		default:
			found++
		}
	}
	if found != 1 {
		t.Fatalf("the console's sync trust mount found %d times", found)
	}
	consoles := 0
	for _, name := range []string{"compose.production.yaml", "compose.enroll.yaml"} {
		b, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", "deploy", "hardening", "compose", name)))
		if err != nil {
			t.Fatal(err)
		}
		inConsole := false
		for _, l := range strings.Split(string(b), "\n") {
			if composeService.MatchString(l) {
				inConsole = composeService.FindStringSubmatch(l)[1] == "console"
			}
			if strings.HasPrefix(strings.TrimSpace(l), "command:") && strings.Contains(l, `"-sync-trust"`) {
				if !inConsole {
					t.Errorf("%s: -sync-trust outside the console: %s", name, l)
				} else if !strings.Contains(l, `"-sync-trust", "`+target+`/trust.json"`) {
					t.Errorf("%s: -sync-trust outside the mounted folder", name)
				} else {
					consoles++
				}
			}
		}
	}
	if consoles != 2 {
		t.Fatalf("-sync-trust passed to %d console commands, want 2", consoles)
	}
}

// BK-CO39: with the control-plane sync on (compose.sync.yaml, added by start.sh only when POSSESSIO_SYNC_CONFIG is set),
// the console gets only the copy of the bundle the gate applied, read-only, from a folder of its own, and -sync-bundle
// points inside that mount. The gate's state directory (anchor, change log) and the sync configuration (mTLS key) are
// the gate's alone. Without the file nothing changes: no other compose file mounts any of it or passes -sync-bundle.
func TestConsoleSyncBundleMount(t *testing.T) {
	const (
		syncFile   = "deploy/hardening/compose/compose.sync.yaml"
		bundleHost = "${POSSESSIO_DATA_DIR:-/srv/possessio}/sync-bundle"
		bundleDir  = "/var/lib/possessio-sync-bundle"
		stateHost  = "${POSSESSIO_DATA_DIR:-/srv/possessio}/sync-state"
		stateDir   = "/var/lib/possessio-sync"
		confHost   = "${POSSESSIO_CONFIG_DIR:-/etc/possessio}/sync"
	)
	bundles, states, confs := 0, 0, 0
	for _, m := range composeMounts(t) {
		host, tgt, opts := m.split()
		switch {
		case strings.Contains(host, "sync-bundle") || strings.HasPrefix(tgt, bundleDir):
			if m.service != "console" || m.file != syncFile || host != bundleHost || tgt != bundleDir || opts != "ro" {
				t.Errorf("%s: service %s mounts the bundle copy as %s", m.file, m.service, m.line)
			}
			bundles++
		case strings.Contains(host, "sync-state") || tgt == stateDir || strings.HasPrefix(tgt, stateDir+"/"):
			if m.service != "gate" || m.file != syncFile || host != stateHost || tgt != stateDir || opts != "" {
				t.Errorf("%s: service %s mounts the gate's sync state as %s", m.file, m.service, m.line)
			}
			states++
		case host == confHost || tgt == "/etc/possessio/sync":
			if m.service != "gate" || m.file != syncFile || opts != "ro" {
				t.Errorf("%s: service %s mounts the sync configuration as %s", m.file, m.service, m.line)
			}
			confs++
		case m.service == "console" && strings.Contains(host, "sync") && !strings.HasSuffix(host, "/sync-trust"):
			t.Errorf("%s: the console mounts %s", m.file, m.line)
		}
	}
	if bundles != 1 || states != 1 || confs != 1 {
		t.Fatalf("bundle copy, gate state and sync configuration mounted %d, %d and %d times, want 1 each", bundles, states, confs)
	}

	// -sync-bundle goes in the console's entrypoint (the image's own, plus the option), so it adds to whichever command
	// is in force (production or enrollment), and only in compose.sync.yaml.
	df, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", "deploy", "container", "images", "go-service.Dockerfile")))
	if err != nil {
		t.Fatal(err)
	}
	image := ""
	inStage := false
	for _, l := range strings.Split(string(df), "\n") {
		if strings.HasPrefix(l, "FROM ") {
			inStage = strings.HasSuffix(strings.TrimSpace(l), " AS console")
		}
		if inStage && strings.HasPrefix(l, "ENTRYPOINT ") {
			image = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(l, "ENTRYPOINT ")), "["), "]")
		}
	}
	if image == "" {
		t.Fatal("console ENTRYPOINT not found in go-service.Dockerfile")
	}
	want := "[" + image + `, "-sync-bundle", "` + bundleDir + `/bundle.json"]`
	entrypoints := 0
	deploy := os.DirFS(filepath.Join("..", "..", "deploy"))
	err = fs.WalkDir(deploy, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(d.Name(), "compose") || !strings.HasSuffix(d.Name(), ".yaml") {
			return err
		}
		b, err := fs.ReadFile(deploy, p)
		if err != nil {
			return err
		}
		rel := "deploy/" + p
		svc := ""
		for _, l := range strings.Split(string(b), "\n") {
			if composeService.MatchString(l) {
				svc = composeService.FindStringSubmatch(l)[1]
			}
			if !strings.Contains(l, `"-sync-bundle"`) || strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			ep := strings.TrimSpace(l)
			switch {
			case rel != syncFile || svc != "console" || !strings.HasPrefix(ep, "entrypoint:"):
				t.Errorf("%s: -sync-bundle outside the console's entrypoint in %s: %s", rel, syncFile, l)
			case strings.TrimSpace(strings.TrimPrefix(ep, "entrypoint:")) != want:
				t.Errorf("%s: console entrypoint %s, want %s", rel, ep, want)
			default:
				entrypoints++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if entrypoints != 1 {
		t.Fatalf("-sync-bundle in %d console entrypoints, want 1", entrypoints)
	}
}

// treeSum is the SHA-256 of every file under dir, by name.
func treeSum(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	root := os.DirFS(dir)
	if err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(root, p)
		if err != nil {
			return err
		}
		if strings.HasPrefix(p, "audit/") || p == sessionsFile { // the trail and the sessions are the console's own
			return nil
		}
		h := sha256.Sum256(b)
		out[p] = hex.EncodeToString(h[:])
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// The new read-only screens (installation, PKI, devices, challenge,
// parameters, policy, containment through sensors, limits) and the
// promote preview change no file, whatever the method.
func TestReadOnlyScreensWriteNothing(t *testing.T) {
	r, ck := newAppsRig(t)
	spool := t.TempDir()
	r.srv.cfg.SupportSpool = spool
	for name, body := range map[string]string{
		stateFile:   "2026-12-01T11:59:00Z possessio-gate-1 status=\"Up 2 hours (healthy)\" image=registry/possessio/gate@sha256:00\n",
		certsFile:   "2026-12-01T11:59:00Z certificate name=internal-ca kind=ca self_signed=no not_after=\"Dec  1 00:00:00 2036 GMT\"\n",
		l7SpoolFile: "2026-12-01T11:00:00Z {\"code\":429,\"flags\":\"RL\",\"source\":\"198.51.100.7\"}\n",
	} {
		if err := os.WriteFile(filepath.Join(spool, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before, beforeSpool := treeSum(t, r.dir), treeSum(t, spool)
	for _, p := range []string{"/api/install", "/api/pki", "/api/devices", "/api/challenge", "/api/parameters", "/api/policy/status", "/api/sensors", "/api/l7"} {
		for _, m := range []string{"GET", "POST"} {
			var body any
			if m == "POST" {
				body = map[string]string{"mode": "enforce", "apply": "yes"}
			}
			if res := r.do(m, p, body, ck, nil); res.code >= 500 {
				t.Fatalf("%s %s: %d %s", m, p, res.code, res.body)
			}
		}
	}
	for _, to := range []string{"enforce", "monitor"} {
		r.do("POST", "/api/promote/preview", map[string]string{"target": "app", "name": "dvwa", "to": to}, ck, nil)
		r.do("POST", "/api/promote/preview", map[string]string{"target": "waf", "to": to}, ck, nil)
	}
	after, afterSpool := treeSum(t, r.dir), treeSum(t, spool)
	for _, x := range []struct {
		name string
		b, a map[string]string
	}{{"state and configuration", before, after}, {"spool", beforeSpool, afterSpool}} {
		if len(x.b) != len(x.a) {
			t.Fatalf("%s: %d files before, %d after", x.name, len(x.b), len(x.a))
		}
		for k, v := range x.b {
			if x.a[k] != v {
				t.Fatalf("%s: %s changed", x.name, k)
			}
		}
	}
}
