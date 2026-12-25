// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisory

import (
	"os"
	"strings"
	"testing"
	"time"
)

func mustV(t *testing.T, s string) Version {
	t.Helper()
	v, err := ParseVersion(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func at(t *testing.T, s string) time.Time {
	t.Helper()
	x, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func fixtures(t *testing.T) ([]Advisory, []Release) {
	t.Helper()
	a, err := os.ReadFile("testdata/envoy-advisories-2026-12.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := os.ReadFile("testdata/envoy-releases-2026-12.json")
	if err != nil {
		t.Fatal(err)
	}
	advs, err := ParseAdvisories(string(a))
	if err != nil {
		t.Fatal(err)
	}
	rels, err := ParseReleases(string(r))
	if err != nil {
		t.Fatal(err)
	}
	return advs, rels
}

func pinAt(t *testing.T, ver string) []Pin {
	return []Pin{
		{Name: "envoy", Tag: "distroless-v" + ver, Digest: "sha256:" + strings.Repeat("a", 64), Version: mustV(t, ver)},
		{Name: "envoy-lab", Tag: "v" + ver, Digest: "sha256:" + strings.Repeat("b", 64), Version: mustV(t, ver)},
	}
}

func kinds(r Report) map[Kind]int {
	m := map[Kind]int{}
	for _, f := range r.Findings {
		m[f.Kind]++
	}
	return m
}

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]string{"1.36.13": "1.36.13", "v1.36.13": "1.36.13", "distroless-v1.40.2": "1.40.2"} {
		if got := mustV(t, in).String(); got != want {
			t.Errorf("%s: got %s", in, got)
		}
	}
	for _, bad := range []string{"", "v1.36", "1.36-latest", "latest", "v1.36.13-dev", "1.2.3.4"} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// BK-EX62: a fixed version in the same line decides before the range, which often ignores backports.
func TestJudge(t *testing.T) {
	brotli := Advisory{Affected: []Affected{{Range: " >= 1.18.0, <1.40.0", Patched: "1.36.12 1.37.8 1.38.6 1.39.3"}}}
	open := Advisory{Affected: []Affected{{Range: ">= 1.33.0", Patched: "1.36.12 1.37.8 1.38.6 1.39.3"}}}
	comma := Advisory{Affected: []Affected{{Range: "<1.40.0", Patched: "1.39.1, 1.38.4, 1.37.6, 1.36.10"}}}
	cases := []struct {
		name string
		a    Advisory
		v    string
		want state
		fix  string
	}{
		{"line fix pending", brotli, "1.36.11", affected, "1.36.12"},
		{"line fix applied", brotli, "1.36.13", notAffected, ""},
		{"range ignores backport", comma, "1.36.13", notAffected, ""},
		{"no fix in line, in range", brotli, "1.35.9", affected, ""},
		{"out of range", brotli, "1.40.0", notAffected, ""},
		{"open range, line cut after fixes", open, "1.40.1", notAffected, ""},
		{"open range, older line", open, "1.34.2", affected, ""},
		{"open range, below range", open, "1.32.0", notAffected, ""},
		{"spaces between terms", Advisory{Affected: []Affected{{Range: ">=1.29 <1.31"}}}, "1.36.13", notAffected, ""},
		{"spaces between terms, in range", Advisory{Affected: []Affected{{Range: ">=1.29 <1.31"}}}, "1.30.4", affected, ""},
		{"commit range", Advisory{Affected: []Affected{{Range: "envoyproxy/envoy master between 2d69e30 and 3b5acb2", Patched: "master that includes 3b5acb2"}}}, "1.36.13", undecided, ""},
		{"no data", Advisory{}, "1.36.13", undecided, ""},
		{"unreadable range", Advisory{Affected: []Affected{{Range: "1.29.x || main"}}}, "1.36.13", undecided, ""},
	}
	for _, c := range cases {
		s, fix := judge(c.a, mustV(t, c.v))
		got := ""
		if fix != nil {
			got = fix.String()
		}
		if s != c.want || got != c.fix {
			t.Errorf("%s: got %v %q, want %v %q", c.name, s, got, c.want, c.fix)
		}
	}
}

// BK-EX61, BK-EX64: the pin of the repository (1.36.13) against the real public data: no advisory affects it, but
// the line is out of support and newer lines got security releases after its last one.
func TestAssessPinnedToday(t *testing.T) {
	advs, rels := fixtures(t)
	rep := Assess(pinAt(t, "1.36.13"), nil, advs, rels, Options{Now: at(t, "2026-12-11T21:00:00Z")})
	k := kinds(rep)
	if k[KindAdvisory] != 0 || k[KindSecurityRelease] != 0 || k[KindUnsupported] != 1 || k[KindOtherLines] != 1 {
		t.Fatalf("findings %v", rep.Findings)
	}
	if rep.Target != nil || rep.Exit() != ExitTriage {
		t.Fatalf("target %v exit %d", rep.Target, rep.Exit())
	}
	for _, f := range rep.Findings {
		if f.Kind == KindOtherLines && !strings.Contains(strings.Join(f.Releases, " "), "v1.37.10") {
			t.Fatalf("other lines %v", f.Releases)
		}
	}
}

// BK-EX62, BK-EX63: replayed on 2026-10-12, 1.36.11 has a high and a medium advisory within their deadlines and a
// security release of its own line; the smallest version clearing everything is 1.36.12.
func TestAssessPending(t *testing.T) {
	advs, rels := fixtures(t)
	rep := Assess(pinAt(t, "1.36.11"), nil, advs, rels, Options{Now: at(t, "2026-10-12T00:00:00Z")})
	k := kinds(rep)
	if k[KindAdvisory] != 2 || k[KindSecurityRelease] != 1 || k[KindUnsupported] != 0 {
		t.Fatalf("findings %+v", rep.Findings)
	}
	if rep.Exit() != ExitPending || rep.Target == nil || rep.Target.String() != "1.36.12" {
		t.Fatalf("exit %d target %v", rep.Exit(), rep.Target)
	}
	for _, f := range rep.Findings {
		if f.ID == "GHSA-8vc2-jrm4-835w" {
			if f.Severity != "high" || !f.Deadline.Equal(at(t, "2026-10-13T10:45:59Z")) || f.Overdue {
				t.Fatalf("high deadline %+v", f)
			}
		}
	}
}

// BK-EX63: past a deadline the exit is the alarm; critical uses 72 h from publication.
func TestAssessOverdue(t *testing.T) {
	advs, rels := fixtures(t)
	rep := Assess(pinAt(t, "1.36.11"), nil, advs, rels, Options{Now: at(t, "2026-10-24T00:00:00Z")})
	if rep.Exit() != ExitOverdue {
		t.Fatalf("exit %d", rep.Exit())
	}
	for _, f := range rep.Findings {
		if f.ID == "GHSA-3wvj-j6qm-62mr" && (!f.Deadline.Equal(at(t, "2026-10-26T16:03:27Z")) || f.Overdue) {
			t.Fatalf("critical deadline %+v", f)
		}
	}
}

func TestAssessWithdrawnAndUndecided(t *testing.T) {
	now := at(t, "2026-12-11T00:00:00Z")
	pub := at(t, "2026-12-01T00:00:00Z")
	advs := []Advisory{
		{ID: "GHSA-2222-3333-4444", Severity: "critical", Published: pub, Withdrawn: true,
			Affected: []Affected{{Range: "<2.0.0"}}},
		{ID: "GHSA-5555-6666-7777", Severity: "high", Published: pub},
	}
	rep := Assess(pinAt(t, "1.36.13"), nil, advs, nil, Options{Now: now})
	k := kinds(rep)
	if k[KindAdvisory] != 0 || k[KindUnknown] != 1 || rep.Exit() != ExitTriage {
		t.Fatalf("findings %+v", rep.Findings)
	}
}

func TestAssessDrift(t *testing.T) {
	refs := []Ref{{File: "deploy/lab/compose.yaml", Line: 3, Tag: "v1.36.2", Version: mustV(t, "1.36.2")}}
	rep := Assess(pinAt(t, "1.36.13"), refs, nil, nil, Options{Now: at(t, "2026-12-11T00:00:00Z")})
	if kinds(rep)[KindDrift] != 1 || rep.Exit() != ExitTriage {
		t.Fatalf("findings %+v", rep.Findings)
	}
}

// BK-EX61: a member the watch reads with the wrong type refuses the whole list.
func TestParseAdvisoriesRefuses(t *testing.T) {
	good := `{"ghsa_id":"GHSA-3wvj-j6qm-62mr","published_at":"2026-10-23T16:03:27Z","severity":"critical"}`
	if _, err := ParseAdvisories("[" + good + "]"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{}`,
		`[{"ghsa_id":"GHSA-aaaa-j6qm-62mr","published_at":"2026-10-23T16:03:27Z"}]`,
		`[{"ghsa_id":"GHSA-3wvj-j6qm-62mr","published_at":"2026-10-23"}]`,
		`[{"ghsa_id":"GHSA-3wvj-j6qm-62mr","published_at":"2026-10-23T16:03:27Z","severity":9}]`,
		`[{"ghsa_id":"GHSA-3wvj-j6qm-62mr","published_at":"2026-10-23T16:03:27Z","severity":"severe"}]`,
		`[{"ghsa_id":"GHSA-3wvj-j6qm-62mr","published_at":"2026-10-23T16:03:27Z","vulnerabilities":{}}]`,
		`[{"ghsa_id":"GHSA-3wvj-j6qm-62mr","published_at":"2026-10-23T16:03:27Z","cve_id":"CVE-26-1"}]`,
		`[{"ghsa_id":"GHSA-3wvj-j6qm-62mr","ghsa_id":"GHSA-3wvj-j6qm-62mr","published_at":"2026-10-23T16:03:27Z"}]`,
	} {
		if _, err := ParseAdvisories(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ParseReleases(`[{"tag_name":"v1.36.13","published_at":1}]`); err == nil {
		t.Error("release with numeric date accepted")
	}
	rs, err := ParseReleases(`[{"tag_name":"v1.36.13","published_at":"2026-10-12T17:12:19Z"},{"tag_name":"v1.41.0-dev","published_at":"2026-10-12T17:12:19Z"},{"tag_name":"v1.36.14","draft":true,"published_at":"2026-10-12T17:12:19Z"}]`)
	if err != nil || len(rs) != 1 {
		t.Fatalf("releases %v %v", rs, err)
	}
}

const lockText = `# comentário
envoy          envoyproxy/envoy                             distroless-v1.36.11    sha256:` + "1111111111111111111111111111111111111111111111111111111111111111" + `
redis          cgr.dev/chainguard/redis                     latest                 sha256:` + "2222222222222222222222222222222222222222222222222222222222222222" + `
envoy-lab      envoyproxy/envoy                             v1.36.11               sha256:` + "3333333333333333333333333333333333333333333333333333333333333333" + `
`

func TestParseLockAndRefs(t *testing.T) {
	pins, err := ParseLock(lockText)
	if err != nil || len(pins) != 2 || pins[0].Tag != "distroless-v1.36.11" || pins[1].Version.String() != "1.36.11" {
		t.Fatalf("pins %v %v", pins, err)
	}
	for _, bad := range []string{
		"redis cgr.dev/chainguard/redis latest sha256:" + strings.Repeat("2", 64) + "\n",
		"envoy envoyproxy/envoy v1.36-latest sha256:" + strings.Repeat("1", 64) + "\n",
		"envoy envoyproxy/envoy v1.36.11 -\n",
	} {
		if _, err := ParseLock(bad); err == nil {
			t.Errorf("lock accepted: %s", bad)
		}
	}
	refs, err := ScanRefs("x.yaml", "a\n  image: envoyproxy/envoy:distroless-v1.36.11@sha256:"+strings.Repeat("1", 64)+"\nb ${E:-envoyproxy/envoy:v1.36.11}\n")
	if err != nil || len(refs) != 2 || refs[0].Line != 2 || refs[1].Digest != "" {
		t.Fatalf("refs %+v %v", refs, err)
	}
	if d := Drift(pins, refs); len(d) != 0 {
		t.Fatalf("drift %v", d)
	}
	if _, err := ScanRefs("x.sh", "IMG=envoyproxy/envoy:v1.34-latest\n"); err == nil {
		t.Fatal("floating tag accepted")
	}
}

// BK-EX65: the patch moves tag and digest together, only on the Envoy lines, and never applies itself.
func TestPlanPatchResolved(t *testing.T) {
	pins, _ := ParseLock(lockText)
	compose := "services:\n  edge:\n    image: envoyproxy/envoy:distroless-v1.36.11@sha256:" + strings.Repeat("1", 64) + "\n    user: \"101\"\n"
	files := map[string]string{LockFile: lockText, "deploy/lab/compose.yaml": compose}
	nd, nl := "sha256:"+strings.Repeat("d", 64), "sha256:"+strings.Repeat("e", 64)
	changes, err := PlanPatch(pins, mustV(t, "1.36.12"), files, map[string]string{"distroless-v1.36.12": nd, "v1.36.12": nl})
	if err != nil || len(changes) != 2 {
		t.Fatalf("changes %d %v", len(changes), err)
	}
	diff, err := UnifiedDiff(changes)
	if err != nil {
		t.Fatal(err)
	}
	want := "diff --git a/" + LockFile + " b/" + LockFile + "\n--- a/" + LockFile + "\n+++ b/" + LockFile + "\n@@ -1,4 +1,4 @@\n # comentário\n" +
		"-envoy          envoyproxy/envoy                             distroless-v1.36.11    sha256:" + strings.Repeat("1", 64) + "\n" +
		"+envoy          envoyproxy/envoy                             distroless-v1.36.12    " + nd + "\n" +
		" redis          cgr.dev/chainguard/redis                     latest                 sha256:" + strings.Repeat("2", 64) + "\n" +
		"-envoy-lab      envoyproxy/envoy                             v1.36.11               sha256:" + strings.Repeat("3", 64) + "\n" +
		"+envoy-lab      envoyproxy/envoy                             v1.36.12               " + nl + "\n" +
		"diff --git a/deploy/lab/compose.yaml b/deploy/lab/compose.yaml\n--- a/deploy/lab/compose.yaml\n+++ b/deploy/lab/compose.yaml\n@@ -1,4 +1,4 @@\n services:\n   edge:\n" +
		"-    image: envoyproxy/envoy:distroless-v1.36.11@sha256:" + strings.Repeat("1", 64) + "\n" +
		"+    image: envoyproxy/envoy:distroless-v1.36.12@" + nd + "\n" +
		"     user: \"101\"\n"
	if diff != want {
		t.Fatalf("diff:\n%s\nwant:\n%s", diff, want)
	}
}

func TestPlanPatchUnresolved(t *testing.T) {
	pins, _ := ParseLock(lockText)
	compose := "image: envoyproxy/envoy:v1.36.11@sha256:" + strings.Repeat("3", 64) + "\n"
	changes, err := PlanPatch(pins, mustV(t, "1.36.12"), map[string]string{LockFile: lockText, "c.yaml": compose}, nil)
	if err != nil || len(changes) != 2 {
		t.Fatalf("changes %d %v", len(changes), err)
	}
	if !strings.Contains(changes[0].New, "v1.36.12               -\n") {
		t.Fatalf("lock not unresolved:\n%s", changes[0].New)
	}
	if changes[1].New != "image: envoyproxy/envoy:v1.36.12\n" {
		t.Fatalf("compose %q", changes[1].New)
	}
	if _, err := PlanPatch(pins, mustV(t, "1.36.12"), map[string]string{LockFile: lockText}, map[string]string{"v1.36.12": "sha256:bad"}); err == nil {
		t.Fatal("malformed digest accepted")
	}
	if c, _ := PlanPatch(pins, mustV(t, "1.36.11"), map[string]string{LockFile: lockText}, nil); len(c) != 0 {
		t.Fatal("patch to the same version")
	}
}

// BK-EX66: the triage file silences only an undecided advisory, and every entry carries a reason.
func TestTriaged(t *testing.T) {
	tr, err := ParseTriaged("# triagem\nGHSA-fwwh-fc9w-9673 faixa de commits do master de 2020\n\n")
	if err != nil || len(tr) != 1 {
		t.Fatalf("%v %v", tr, err)
	}
	for _, bad := range []string{"GHSA-fwwh-fc9w-9673\n", "GHSA-aaaa-fc9w-9673 motivo\n", "CVE-2020-25018 motivo\n"} {
		if _, err := ParseTriaged(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	pub := at(t, "2026-12-08T00:00:00Z")
	advs := []Advisory{
		{ID: "GHSA-fwwh-fc9w-9673", Severity: "high", Published: pub, Affected: []Affected{{Range: "master between a and b"}}},
		{ID: "GHSA-5555-6666-7777", Severity: "high", Published: pub, Affected: []Affected{{Range: "<2.0.0"}}},
	}
	tr["GHSA-5555-6666-7777"] = "não silencia um aviso que afeta"
	rep := Assess(pinAt(t, "1.36.13"), nil, advs, nil, Options{Now: at(t, "2026-12-11T00:00:00Z"), Triaged: tr})
	k := kinds(rep)
	if rep.Silenced != 1 || k[KindUnknown] != 0 || k[KindAdvisory] != 1 || rep.Exit() != ExitPending {
		t.Fatalf("silenced %d findings %+v", rep.Silenced, rep.Findings)
	}
}
