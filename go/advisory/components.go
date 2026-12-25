// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisory

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Component is one third-party piece the suite pins (BK-EX67). Every line of the lockfile belongs to exactly one
// component; a line that belongs to none refuses the run, so nothing enters the lockfile unwatched.
type Component struct {
	Name     string
	Locks    []string // lockfile names that move together
	Repo     string   // GitHub owner/name; "" when only the digest of the tag is followed
	Packages []string // names in GitHub's advisory database
	Project  string   // name written in the report
	Lines    int      // newest release lines that still get fixes
	// NonEmpty says the project has published advisories in its repository for years: an empty list is a broken source.
	NonEmpty bool
	// NoSwap says why the watch only reports and never writes a swap; "" when it writes one.
	NoSwap string
}

// TetragonFile pins Tetragon (version and one SHA-256 per architecture) outside the lockfile.
const TetragonFile = "deploy/container/base-install.sh"

// tetragonPromise names the Tetragon version without its SHA-256. Every other copy carries both, so a document that
// says what was measured with an older version stays as it is.
const tetragonPromise = "go/opsim/scenario.go"

// VersionsFile pins cosign.
const VersionsFile = "tools/ci/versions.env"

// Components is the table of what the suite pins.
var Components = []Component{
	{Name: "envoy", Locks: []string{"envoy", "envoy-lab"}, Repo: envoyRepo, Project: "Envoy", Lines: 4, NonEmpty: true},
	{Name: "tetragon", Repo: "cilium/tetragon", Packages: []string{"github.com/cilium/tetragon"}, Project: "Tetragon", Lines: 3},
	{Name: "keycloak", Locks: []string{"keycloak"}, Repo: "keycloak/keycloak", Project: "Keycloak", Lines: 1,
		Packages: []string{"org.keycloak:keycloak-services", "org.keycloak:keycloak-core", "org.keycloak:keycloak-parent",
			"org.keycloak:keycloak-quarkus-server", "org.keycloak:keycloak-quarkus-dist", "org.keycloak:keycloak-saml-core",
			"org.keycloak:keycloak-server-spi", "org.keycloak:keycloak-server-spi-private", "org.keycloak:keycloak-model-jpa",
			"org.keycloak:keycloak-model-infinispan", "org.keycloak:keycloak-ldap-federation", "org.keycloak:keycloak-common"}},
	{Name: "vault", Locks: []string{"vault"}, Repo: "hashicorp/vault", Packages: []string{"github.com/hashicorp/vault"}, Project: "Vault", Lines: 2},
	{Name: "spire", Locks: []string{"spire-server", "spire-agent"}, Repo: "spiffe/spire", Packages: []string{"github.com/spiffe/spire"}, Project: "SPIRE", Lines: 2},
	{Name: "spiffe-helper", Locks: []string{"spiffe-helper"}, Repo: "spiffe/spiffe-helper", Packages: []string{"github.com/spiffe/spiffe-helper"}, Project: "spiffe-helper", Lines: 1},
	{Name: "step-ca", Locks: []string{"step-ca"}, Repo: "smallstep/certificates", Packages: []string{"github.com/smallstep/certificates"}, Project: "step-ca", Lines: 1},
	{Name: "cosign", Repo: "sigstore/cosign", Packages: []string{"github.com/sigstore/cosign", "github.com/sigstore/cosign/v2", "github.com/sigstore/cosign/v3"},
		Project: "cosign", Lines: 4,
		NoSwap: "o update.sh já instalado exige a versão exata do cosign; trocar o pin sem trocar o binário no servidor do cliente pararia a atualização automática dele"},
	// Rebuilt under the same tag: what moves is the digest.
	{Name: "redis", Locks: []string{"redis"}, Project: "Redis"},
	{Name: "postgres", Locks: []string{"postgres"}, Project: "PostgreSQL"},
	{Name: "bases", Locks: []string{"static", "jre", "go", "golang", "jdk", "distroless-static", "distroless-java", "jdk17-builder"}, Project: "imagens de base"},
	{Name: "lab", Locks: []string{"echo-lab"}, Project: "laboratório"},
}

// LockEntry is one line of the lockfile.
type LockEntry struct{ Name, Image, Tag, Digest string }

// ParseLockAll reads every line of the lockfile.
func ParseLockAll(text string) ([]LockEntry, error) {
	var out []LockEntry
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 4 || !digestRe.MatchString(f[3]) || seen[f[0]] {
			return nil, fmt.Errorf("advisory: %s:%d: malformed or repeated line", LockFile, i+1)
		}
		seen[f[0]] = true
		out = append(out, LockEntry{f[0], f[1], f[2], f[3]})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("advisory: %s is empty", LockFile)
	}
	return out, nil
}

// Uncovered lists what does not match between the lockfile and the table: a line no component watches, or a name the
// table expects and the lockfile lost.
func Uncovered(lock []LockEntry, comps []Component) []string {
	owner := map[string]int{}
	for _, c := range comps {
		for _, n := range c.Locks {
			owner[n]++
		}
	}
	var out []string
	for _, e := range lock {
		if owner[e.Name] != 1 {
			out = append(out, e.Name)
		}
		delete(owner, e.Name)
	}
	for n := range owner {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

var (
	tetraVerRe = regexp.MustCompile(`(?m)^TETRAGON_VERSION=(\d+\.\d+\.\d+)$`)
	tetraSumRe = regexp.MustCompile(`(?m)^TETRAGON_SHA256_(AMD64|ARM64)=([0-9a-f]{64})$`)
	cosignRe   = regexp.MustCompile(`(?m)^COSIGN_VERSION=(v\d+\.\d+\.\d+)$`)
)

// FilePin reads the pin a component keeps outside the lockfile. For Tetragon, Sums has the SHA-256 per architecture.
func FilePin(name, text string) (Pin, map[string]string, error) {
	re := cosignRe
	if name == "tetragon" {
		re = tetraVerRe
	}
	ms := re.FindAllStringSubmatch(text, -1)
	if len(ms) != 1 {
		return Pin{}, nil, fmt.Errorf("advisory: %s: expected exactly one pinned version", name)
	}
	v, err := ParseVersion(ms[0][1])
	if err != nil {
		return Pin{}, nil, err
	}
	p := Pin{Name: name, Tag: ms[0][1], Version: v}
	if name != "tetragon" {
		return p, nil, nil
	}
	sums := map[string]string{}
	for _, m := range tetraSumRe.FindAllStringSubmatch(text, -1) {
		sums[strings.ToLower(m[1])] = m[2]
	}
	if len(sums) != 2 {
		return Pin{}, nil, errors.New("advisory: tetragon: expected one SHA-256 per architecture")
	}
	return p, sums, nil
}

// Swap is one pin that moves. For an image, Old and New are the digests; for Tetragon, the package SHA-256.
type Swap struct {
	Name   string `json:"name"`
	Image  string `json:"image,omitempty"`
	OldTag string `json:"old_tag"`
	NewTag string `json:"new_tag"`
	Old    string `json:"old"`
	New    string `json:"new"`
}

// KindNewVersion is a newer release of the pinned line without security marks: routine, in the weekly round.
const KindNewVersion Kind = "new-version"

// ExitRoutine says there is only routine to propose: new versions or rebuilt images, no security signal.
const ExitRoutine = 13

// Latest is the newest release of the line of v published up to now, or nil when v is it.
func Latest(v Version, rels []Release, now time.Time) *Release {
	var best *Release
	for i, r := range rels {
		if r.Prerelease || r.Published.After(now) || r.Version.Line() != v.Line() || r.Version.Compare(v) <= 0 {
			continue
		}
		if best == nil || r.Version.Compare(best.Version) > 0 {
			best = &rels[i]
		}
	}
	return best
}

// OnlyPackages keeps, of each advisory of the advisory database, the entries of the component's own packages, and
// drops an advisory left without any: a fork's fixed version must not decide for the project.
func OnlyPackages(advs []Advisory, packages []string) []Advisory {
	want := map[string]bool{}
	for _, p := range packages {
		want[p] = true
	}
	var out []Advisory
	for _, a := range advs {
		var keep []Affected
		for _, e := range a.Affected {
			if want[e.Package] {
				keep = append(keep, e)
			}
		}
		if len(keep) > 0 {
			a.Affected = keep
			out = append(out, a)
		}
	}
	return out
}

// Merge joins the repository's advisories with the database's. When both have one, the database's reviewed data
// stays unless it names no fixed version and the repository's does.
func Merge(repo, database []Advisory) []Advisory {
	at := map[string]int{}
	out := append([]Advisory(nil), database...)
	for i, a := range out {
		at[a.ID] = i
	}
	for _, a := range repo {
		i, ok := at[a.ID]
		if !ok {
			out = append(out, a)
			continue
		}
		if !namesFix(out[i]) && namesFix(a) {
			out[i] = a
		}
	}
	return out
}

func namesFix(a Advisory) bool {
	for _, e := range a.Affected {
		if len(versionTokens(e.Patched)) > 0 {
			return true
		}
	}
	return false
}

// Proposal is the version to move to. The smallest fix inside the pinned line comes first, even when another advisory
// is only fixed in a newer line: it is the change that can be made now, and Rest says something stays open.
func (r Report) Proposal() (to *Version, rest bool) {
	if len(r.Versions) == 0 {
		return nil, false
	}
	pin := r.Versions[len(r.Versions)-1]
	if r.Target != nil && r.Target.Line() == pin.Line() {
		return r.Target, false
	}
	for _, f := range r.Findings {
		if f.FixedIn != nil && f.FixedIn.Line() == pin.Line() && (to == nil || f.FixedIn.Compare(*to) > 0) {
			v := *f.FixedIn
			to = &v
		}
	}
	if to != nil {
		return to, true
	}
	return r.Target, false
}

// skipRewrite are the paths a swap leaves alone: history and recorded measurements say what was true then.
func skipRewrite(p string, dir bool) bool {
	base := path.Base(p)
	if dir {
		return base == ".git" || base == "node_modules" || base == "results" || base == "testdata" || base == "build" || base == "target" ||
			(strings.HasPrefix(base, ".") && base != "." && base != ".github")
	}
	return base == "CHANGELOG.md"
}

// ReadTree reads the text files a swap may touch.
func ReadTree(fsys fs.FS) (map[string]string, error) {
	out := map[string]string{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipRewrite(p, true) {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > 2<<20 || skipRewrite(p, false) {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		if s := string(b); !strings.ContainsRune(s, 0) {
			out[p] = s
		}
		return nil
	})
	return out, err
}

var versionBoundary = `([^0-9.]|\.[^0-9]|\.?$)`

// PlanSwaps rewrites the pins and every copy of them. An image copy moves only together with its digest; a copy of
// the old digest that is left behind is an error, because half a swap runs two versions.
func PlanSwaps(swaps []Swap, files map[string]string) ([]Change, error) {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var out []Change
	touched := map[string]bool{}
	for _, p := range paths {
		text := files[p]
		nt := text
		for _, s := range swaps {
			if s.OldTag == s.NewTag && s.Old == s.New {
				continue
			}
			if s.Image == "" { // Tetragon: the version on the lines that name it, and the sums
				if strings.Contains(nt, s.Old) || p == tetragonPromise {
					nt = rewriteTetragon(nt, s)
				}
				continue
			}
			if !digestRe.MatchString(s.New) {
				return nil, fmt.Errorf("advisory: %s: digest of %s:%s not resolved", s.Name, s.Image, s.NewTag)
			}
			if p == LockFile {
				nt = rewriteLock(nt, s)
			}
			nt = strings.ReplaceAll(nt, s.Image+":"+s.OldTag+"@"+s.Old, s.Image+":"+s.NewTag+"@"+s.New)
			if s.Old != s.New && strings.Contains(nt, s.Old) {
				return nil, fmt.Errorf("advisory: %s: a copy of the old digest of %s is not in the form image:tag@digest", p, s.Name)
			}
		}
		if nt != text {
			out = append(out, Change{p, text, nt})
			touched[p] = true
		}
	}
	for _, s := range swaps {
		want := LockFile
		if s.Image == "" {
			want = TetragonFile
		}
		if !touched[want] {
			return nil, fmt.Errorf("advisory: %s: pin not found in %s", s.Name, want)
		}
	}
	return out, nil
}

func rewriteLock(text string, s Swap) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) == 4 && f[0] == s.Name && f[1] == s.Image && f[2] == s.OldTag && f[3] == s.Old {
			line = strings.Replace(line, " "+s.OldTag+" ", " "+s.NewTag+" ", 1)
			lines[i] = strings.Replace(line, s.Old, s.New, 1)
		}
	}
	return strings.Join(lines, "\n")
}

func rewriteTetragon(text string, s Swap) string {
	text = strings.ReplaceAll(text, s.Old, s.New)
	ov, err1 := ParseVersion(s.OldTag)
	nv, err2 := ParseVersion(s.NewTag)
	if err1 != nil || err2 != nil || ov == nv || !strings.Contains(strings.ToLower(text), "tetragon") {
		return text
	}
	re := regexp.MustCompile(`(^|[^0-9.])` + regexp.QuoteMeta(ov.String()) + versionBoundary)
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.Contains(strings.ToLower(line), "tetragon") {
			// Twice: two versions with one character between them share a boundary.
			for range 2 {
				line = re.ReplaceAllString(line, "${1}"+nv.String()+"${2}")
			}
			lines[i] = line
		}
	}
	return strings.Join(lines, "\n")
}

// TetragonSwaps builds the two swaps of a Tetragon version from the SHA-256 GitHub gives for each package.
func TetragonSwaps(p Pin, sums map[string]string, to Release) ([]Swap, error) {
	var out []Swap
	for _, arch := range []string{"amd64", "arm64"} {
		d, ok := to.Assets["tetragon-"+to.Tag+"-"+arch+".tar.gz"]
		if !ok {
			return nil, fmt.Errorf("advisory: tetragon %s: no SHA-256 for %s in the release", to.Tag, arch)
		}
		out = append(out, Swap{Name: "tetragon-" + arch, OldTag: p.Tag, NewTag: to.Version.String(), Old: sums[arch],
			New: strings.TrimPrefix(d, "sha256:")})
	}
	return out, nil
}
