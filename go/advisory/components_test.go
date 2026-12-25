// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisory

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	d1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	d2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	d3 = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

// BK-EX67: the table covers the repository's lockfile exactly, and a new line without an owner is seen.
func TestTableCoversLockfile(t *testing.T) {
	root := filepath.Join("..", "..")
	b, err := os.ReadFile(filepath.Clean(filepath.Join(root, LockFile)))
	if err != nil {
		t.Fatal(err)
	}
	lock, err := ParseLockAll(string(b))
	if err != nil {
		t.Fatal(err)
	}
	if u := Uncovered(lock, Components); len(u) != 0 {
		t.Fatalf("uncovered %v", u)
	}
	if u := Uncovered(append(lock, LockEntry{"nginx", "nginx", "1.31.11", d1}), Components); len(u) != 1 || u[0] != "nginx" {
		t.Fatalf("new line: %v", u)
	}
	if u := Uncovered(lock[1:], Components); len(u) != 1 || u[0] != lock[0].Name {
		t.Fatalf("lost line: %v", u)
	}
	for _, c := range Components {
		for _, f := range map[string]string{"tetragon": TetragonFile, "cosign": VersionsFile} {
			if len(c.Locks) > 0 || (c.Name == "tetragon") != (f == TetragonFile) {
				continue
			}
			b, err := os.ReadFile(filepath.Clean(filepath.Join(root, filepath.FromSlash(f))))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := FilePin(c.Name, string(b)); err != nil {
				t.Errorf("%s: %v", c.Name, err)
			}
		}
	}
}

// fakeWorld answers as GitHub and as a registry, and records where the GitHub token went.
type fakeWorld struct {
	repo, db, rels string
	digests        map[string]string // repository:tag → digest
	leaked         []string
	down           string // path prefix that answers 500
}

func (f *fakeWorld) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	github := strings.HasPrefix(r.URL.Path, "/gh/")
	if !github && strings.Contains(r.Header.Get("Authorization"), "ghtoken") {
		f.leaked = append(f.leaked, r.URL.Path)
	}
	if f.down != "" && strings.HasPrefix(r.URL.Path, f.down) {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/security-advisories"):
		_, _ = w.Write([]byte(f.repo))
	case r.URL.Path == "/gh/advisories":
		_, _ = w.Write([]byte(f.db))
	case strings.HasSuffix(r.URL.Path, "/releases"):
		_, _ = w.Write([]byte(f.rels))
	case strings.HasPrefix(r.URL.Path, "/auth"):
		_, _ = w.Write([]byte(`{"token":"pull"}`))
	case strings.HasPrefix(r.URL.Path, "/v2/"):
		p := strings.Replace(strings.TrimPrefix(r.URL.Path, "/v2/"), "/manifests/", ":", 1)
		if d := f.digests[p]; d != "" && r.Header.Get("Authorization") == "Bearer pull" {
			w.Header().Set("Docker-Content-Digest", d)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	default:
		w.WriteHeader(http.StatusTeapot)
	}
}

func (f *fakeWorld) client(t *testing.T) Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return Client{HTTP: srv.Client(), Token: "ghtoken", Sources: Sources{GitHubAPI: srv.URL + "/gh", RegistryAuth: srv.URL + "/auth",
		Registry: srv.URL, Registries: map[string]Registry{"cgr.dev": {srv.URL + "/auth", srv.URL, "cgr.dev"}}}}
}

func rel(tag, when, body string) string {
	return fmt.Sprintf(`{"tag_name":%q,"published_at":%q,"body":%q}`, tag, when, body)
}

// The shape of GitHub's advisory database: one entry per package and line, first_patched_version in the singular. The
// ids are made up; the versions follow a real case, a fix backported to three lines and another only in the new major.
const dbVault = `[
 {"ghsa_id":"GHSA-2222-3333-4444","cve_id":"CVE-2026-1001","severity":"high","published_at":"2026-12-20T00:00:00Z","vulnerabilities":[
  {"package":{"ecosystem":"go","name":"github.com/openbao/openbao"},"vulnerable_version_range":">= 0.1.0, < 9.0.0","first_patched_version":"9.0.0"},
  {"package":{"ecosystem":"go","name":"github.com/hashicorp/vault"},"vulnerable_version_range":">= 1.21.0, < 1.21.5","first_patched_version":"1.21.5"},
  {"package":{"ecosystem":"go","name":"github.com/hashicorp/vault"},"vulnerable_version_range":">= 1.20.0, < 1.20.10","first_patched_version":"1.20.10"}]},
 {"ghsa_id":"GHSA-5555-6666-7777","severity":"unknown","published_at":"2026-12-20T00:00:00Z","vulnerabilities":[
  {"package":{"ecosystem":"go","name":"github.com/hashicorp/vault"},"vulnerable_version_range":"< 2.0.0","first_patched_version":"2.0.0"}]}]`

func vaultWorld() *fakeWorld {
	return &fakeWorld{repo: "[]", db: dbVault,
		rels:    "[" + rel("v2.0.0", "2026-12-19T00:00:00Z", "") + "," + rel("v1.21.5", "2026-12-19T00:00:00Z", "") + "," + rel("v1.21.1", "2026-10-01T00:00:00Z", "") + "]",
		digests: map[string]string{"hashicorp/vault:1.21.5": d2, "hashicorp/vault:1.21.1": d1}}
}

func comp(t *testing.T, name string) []Component {
	t.Helper()
	for _, c := range Components {
		if c.Name == name {
			return []Component{c}
		}
	}
	t.Fatalf("no component %s", name)
	return nil
}

// BK-EX68: the database's advisory counts, only the project's own package decides, the fix inside the line is
// proposed first and what stays open is said. The GitHub token never reaches a registry.
func TestWatchVault(t *testing.T) {
	f := vaultWorld()
	lock := []LockEntry{{"vault", "hashicorp/vault", "1.21.1", d1}}
	p := f.client(t).Watch(context.Background(), comp(t, "vault"), Round{Now: at(t, "2026-12-22T00:00:00Z"), Lock: lock})
	it := p.Items[0]
	if it.Err != nil || p.Exit() != ExitPending || it.Kind != "security" || len(it.Report.Findings) != 2 {
		t.Fatalf("%+v exit %d", it, p.Exit())
	}
	if len(it.Swaps) != 1 || it.Swaps[0] != (Swap{"vault", "hashicorp/vault", "1.21.1", "1.21.5", d1, d2}) {
		t.Fatalf("swaps %+v", it.Swaps)
	}
	if len(it.Notes) != 1 || !strings.Contains(it.Notes[0], "não fecha tudo") {
		t.Fatalf("notes %v", it.Notes)
	}
	if len(f.leaked) != 0 {
		t.Fatalf("GitHub token sent to %v", f.leaked)
	}
	// The backport has no public image: the version that clears everything is proposed, with the change of line said.
	f.digests = map[string]string{"hashicorp/vault:2.0.0": d3}
	p = f.client(t).Watch(context.Background(), comp(t, "vault"), Round{Now: at(t, "2026-12-22T00:00:00Z"), Lock: lock})
	if it = p.Items[0]; it.Err != nil || it.Swaps[0].NewTag != "2.0.0" || len(it.Notes) != 2 {
		t.Fatalf("no public backport: %+v", it)
	}
	p = f.client(t).Watch(context.Background(), comp(t, "vault"), Round{Now: at(t, "2026-12-28T00:00:00Z"), Lock: lock})
	if p.Exit() != ExitOverdue {
		t.Fatalf("overdue: %d", p.Exit())
	}
}

// BK-EX69: routine is only in the routine round, never crosses the line, and a rebuilt image moves only the digest.
func TestWatchRoutine(t *testing.T) {
	f := vaultWorld()
	f.db = "[]"
	lock := []LockEntry{{"vault", "hashicorp/vault", "1.21.1", d1}, {"redis", "cgr.dev/chainguard/redis", "latest", d1}}
	comps := append(comp(t, "vault"), comp(t, "redis")...)
	f.digests["chainguard/redis:latest"] = d3
	now := at(t, "2026-12-22T00:00:00Z")
	p := f.client(t).Watch(context.Background(), comps, Round{Now: now, Lock: lock})
	if p.Exit() != ExitOK || len(p.Items[0].Swaps)+len(p.Items[1].Swaps) != 0 {
		t.Fatalf("security round: %d %+v", p.Exit(), p.Items)
	}
	p = f.client(t).Watch(context.Background(), comps, Round{Now: now, Lock: lock, Routine: true})
	if p.Exit() != ExitRoutine || p.Items[0].Swaps[0].NewTag != "1.21.5" || p.Items[0].Kind != "routine" {
		t.Fatalf("routine: %d %+v", p.Exit(), p.Items)
	}
	if s := p.Items[1].Swaps[0]; s.OldTag != "latest" || s.NewTag != "latest" || s.New != d3 {
		t.Fatalf("rebuilt: %+v", s)
	}
}

// ST-1220: a source that fails marks its component and does not hide the alarm of another one; an empty list from a
// project that has advisories, and an empty release list, are failures too.
func TestWatchFailedSource(t *testing.T) {
	f := vaultWorld()
	lock := []LockEntry{{"vault", "hashicorp/vault", "1.21.1", d1}, {"redis", "cgr.dev/chainguard/redis", "latest", d1},
		{"envoy", "envoyproxy/envoy", "distroless-v1.36.13", d1}, {"envoy-lab", "envoyproxy/envoy", "v1.36.13", d2}}
	late := Round{Now: at(t, "2026-12-28T00:00:00Z"), Lock: lock, Routine: true}
	p := f.client(t).Watch(context.Background(), append(comp(t, "redis"), append(comp(t, "envoy"), comp(t, "vault")...)...), late)
	if p.Items[0].Err == nil || p.Items[1].Err == nil || p.Exit() != ExitOverdue {
		t.Fatalf("%v %v %d", p.Items[0].Err, p.Items[1].Err, p.Exit())
	}
	p = f.client(t).Watch(context.Background(), comp(t, "redis"), late)
	if p.Exit() != ExitError {
		t.Fatalf("only a failure: %d", p.Exit())
	}
	f.rels = "[]"
	if p = f.client(t).Watch(context.Background(), comp(t, "vault"), late); p.Exit() != ExitError {
		t.Fatalf("no release: %d", p.Exit())
	}
	f = vaultWorld()
	f.digests = nil // the fixed image does not exist yet: the advisory stays, the swap waits
	if p = f.client(t).Watch(context.Background(), comp(t, "vault"), late); p.Exit() != ExitOverdue || p.Items[0].Err == nil || len(p.Items[0].Swaps) != 0 {
		t.Fatalf("image missing: %+v", p.Items[0])
	}
}

// BK-EX70: Tetragon takes both sums from the release; without one of them there is no swap. cosign is only reported.
func TestWatchFilePins(t *testing.T) {
	sum := func(c string) string { return strings.Repeat(c, 64) }
	files := map[string]string{
		TetragonFile: "TETRAGON_VERSION=1.8.0\nTETRAGON_SHA256_AMD64=" + sum("a") + "\nTETRAGON_SHA256_ARM64=" + sum("b") + "\n",
		VersionsFile: "COSIGN_VERSION=v2.6.5\n",
	}
	asset := func(tag, arch, c string) string {
		return fmt.Sprintf(`{"name":"tetragon-%s-%s.tar.gz","digest":"sha256:%s"}`, tag, arch, sum(c))
	}
	r := func(assets string) string {
		return `[{"tag_name":"v1.8.1","published_at":"2026-12-20T00:00:00Z","body":"### Security fixes\nCVE-2026-1002","assets":[` + assets + `]},` +
			rel("v1.8.0", "2026-10-01T00:00:00Z", "") + `]`
	}
	f := &fakeWorld{repo: "[]", db: "[]", rels: r(asset("v1.8.1", "amd64", "c") + "," + asset("v1.8.1", "arm64", "d"))}
	round := Round{Now: at(t, "2026-12-22T00:00:00Z"), Files: files}
	p := f.client(t).Watch(context.Background(), comp(t, "tetragon"), round)
	if p.Exit() != ExitPending || len(p.Items[0].Swaps) != 2 || p.Items[0].Swaps[1].New != sum("d") {
		t.Fatalf("%d %+v", p.Exit(), p.Items[0])
	}
	ch, err := PlanSwaps(p.Items[0].Swaps, files)
	if err != nil || len(ch) != 1 || ch[0].New != "TETRAGON_VERSION=1.8.1\nTETRAGON_SHA256_AMD64="+sum("c")+"\nTETRAGON_SHA256_ARM64="+sum("d")+"\n" {
		t.Fatalf("%v %+v", err, ch)
	}
	f.rels = r(asset("v1.8.1", "amd64", "c"))
	if p = f.client(t).Watch(context.Background(), comp(t, "tetragon"), round); p.Items[0].Err == nil || len(p.Items[0].Swaps) != 0 {
		t.Fatalf("one sum: %+v", p.Items[0])
	}
	f.rels = "[" + rel("v2.6.6", "2026-12-20T00:00:00Z", "CVE-2026-1003") + "," + rel("v2.6.5", "2026-10-01T00:00:00Z", "") + "]"
	p = f.client(t).Watch(context.Background(), comp(t, "cosign"), round)
	if p.Exit() != ExitPending || len(p.Items[0].Swaps) != 0 || len(p.Items[0].Notes) != 1 {
		t.Fatalf("cosign: %d %+v", p.Exit(), p.Items[0])
	}
}

// BK-EX71: on the real tree a swap moves the lock line and every copy, keeps history and measurements, and applies
// to nothing by half.
func TestPlanSwapsRealTree(t *testing.T) {
	root, err := os.OpenRoot(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	files, err := ReadTree(root.FS())
	if err != nil {
		t.Fatal(err)
	}
	lock, err := ParseLockAll(files[LockFile])
	if err != nil {
		t.Fatal(err)
	}
	var swaps []Swap
	for _, e := range lock {
		swaps = append(swaps, Swap{e.Name, e.Image, e.Tag, e.Tag, e.Digest, "sha256:" + strings.Repeat("0", 63) + "1"})
	}
	ch, err := PlanSwaps(swaps, files)
	if err != nil {
		t.Fatal(err)
	}
	after := map[string]string{}
	for p, s := range files {
		after[p] = s
	}
	for _, c := range ch {
		if strings.Contains(c.File, "results/") || c.File == "CHANGELOG.md" {
			t.Errorf("history rewritten: %s", c.File)
		}
		after[c.File] = c.New
	}
	for p, s := range after {
		for _, e := range lock {
			if strings.Contains(s, e.Digest) {
				t.Errorf("%s: old digest of %s left behind", p, e.Name)
			}
		}
	}
	if after["deploy/hardening/compose/compose.production.yaml"] == files["deploy/hardening/compose/compose.production.yaml"] {
		t.Error("production compose untouched")
	}
	if _, err := UnifiedDiff(ch); err != nil {
		t.Fatal(err)
	}
	pin, sums, err := FilePin("tetragon", files[TetragonFile])
	if err != nil {
		t.Fatal(err)
	}
	ts, err := TetragonSwaps(pin, sums, Release{Tag: "v9.9.9", Version: Version{9, 9, 9}, Assets: map[string]string{
		"tetragon-v9.9.9-amd64.tar.gz": d1, "tetragon-v9.9.9-arm64.tar.gz": d2}})
	if err != nil {
		t.Fatal(err)
	}
	if ch, err = PlanSwaps(ts, files); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range ch {
		got[c.File] = c.New
	}
	// The simulator that states the measured Tetragon version stays out of the public tree; where it exists, it moves too.
	want := []string{TetragonFile, "docs/self-install.md", "deploy/container/test/install.test.sh"}
	if _, ok := files[tetragonPromise]; ok {
		want = append(want, tetragonPromise)
	}
	for _, p := range want {
		if !strings.Contains(got[p], "9.9.9") || strings.Contains(got[p], "etragon-v"+pin.Tag) {
			t.Errorf("%s keeps the old Tetragon", p)
		}
	}

	files["x.yaml"] = "image: " + lock[0].Digest + "\n"
	if _, err = PlanSwaps(swaps[:1], files); err == nil {
		t.Error("loose copy of a digest accepted")
	}
	if _, err = PlanSwaps([]Swap{{"x", "x/y", "1.0.0", "1.0.1", d1, d2}}, map[string]string{LockFile: "\n"}); err == nil {
		t.Error("swap of a pin that is not in the lockfile accepted")
	}
}

// ST-1221: the plan crosses jobs as a file; anything outside the table or the exact forms is refused.
func TestParsePlan(t *testing.T) {
	p := Plan{Schema: PlanSchema, Items: []Item{{Component: "vault", Kind: "security", Swaps: []Swap{{"vault", "hashicorp/vault", "1.21.1", "1.21.5", d1, d2}}},
		{Component: "redis"}}}
	raw, err := p.JSON()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParsePlan(string(raw), Components)
	if err != nil || len(back.Items) != 1 || back.Items[0].Swaps[0] != p.Items[0].Swaps[0] {
		t.Fatalf("%v %+v", err, back)
	}
	for _, r := range [][2]string{
		{`"component": "vault"`, `"component": "nginx"`}, {`"kind": "security"`, `"kind": "x"`}, {`"name": "vault"`, `"name": "redis"`},
		{`"new_tag": "1.21.5"`, `"new_tag": "1.21.5\n- run: id"`}, {d2, "sha256:zz"}, {`"schema": 1`, `"schema": 2`},
		{"hashicorp/vault", "hashicorp/vault;id"}, {`"image": "hashicorp/vault"`, `"image": ""`},
		{`"notes": []`, "\"notes\": [\"``` x\"]"}, {`"notes": []`, `"notes": [], "notes": []`},
	} {
		s := strings.Replace(string(raw), r[0], r[1], 1)
		if s == string(raw) {
			t.Fatalf("no change for %v", r)
		}
		if _, err := ParsePlan(s, Components); err == nil {
			t.Errorf("accepted %v", r)
		}
	}
}

// BK-EX61: an image cannot point the watch at a registry that is not in the table.
func TestRegistryTable(t *testing.T) {
	c := Client{Sources: Public}
	for img, want := range map[string]string{"golang": "library/golang", "envoyproxy/envoy": "envoyproxy/envoy", "quay.io/keycloak/keycloak": "keycloak/keycloak"} {
		if _, repo, err := c.registryOf(img); err != nil || repo != want {
			t.Errorf("%s: %q %v", img, repo, err)
		}
	}
	for _, img := range []string{"evil.example.com/a/b", "quay.io/../x", "a b", "A/b", "x@y"} {
		if _, _, err := c.registryOf(img); err == nil {
			t.Errorf("accepted %q", img)
		}
	}
}
