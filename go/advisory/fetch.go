// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Sources are the fixed endpoints the watch reads (BK-EX61). Tests point them at a local server; the command never
// takes them from a flag, a file or a response.
type Sources struct {
	GitHubAPI    string // https://api.github.com
	RegistryAuth string // https://auth.docker.io
	Registry     string // https://registry-1.docker.io
	// Registries are the other image registries, by the host an image name starts with. Docker Hub uses the two above.
	Registries map[string]Registry
}

// Registry is one image registry: where the anonymous pull token comes from and where the manifests are.
type Registry struct{ Auth, API, Service string }

// Public is the real set of endpoints.
var Public = Sources{
	GitHubAPI:    "https://api.github.com",
	RegistryAuth: "https://auth.docker.io",
	Registry:     "https://registry-1.docker.io",
	Registries: map[string]Registry{
		"quay.io": {"https://quay.io/v2/auth", "https://quay.io", "quay.io"},
		"ghcr.io": {"https://ghcr.io/token", "https://ghcr.io", "ghcr.io"},
		"gcr.io":  {"https://gcr.io/v2/token", "https://gcr.io", "gcr.io"},
		"cgr.dev": {"https://cgr.dev/token", "https://cgr.dev", "cgr.dev"},
	},
}

const (
	envoyRepo    = "envoyproxy/envoy"
	databasePath = "/advisories"
	maxPages     = 20
)

func advisoriesPath(repo string) string { return "/repos/" + repo + "/security-advisories" }
func releasesPath(repo string) string   { return "/repos/" + repo + "/releases" }

// Client reads the sources. Token is an optional GitHub token (only for the rate limit; never logged).
type Client struct {
	HTTP    *http.Client
	Sources Sources
	Token   string
}

func (c Client) http() *http.Client {
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	cp := *hc
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cp
}

var (
	cursorRe = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{1,256}$`)
	nextRe   = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)
)

// nextCursor takes only the "after" cursor out of a Link header; the next URL is rebuilt from the fixed endpoint, so a
// response can never point the watch at another host or path.
func nextCursor(link string) (string, error) {
	m := nextRe.FindStringSubmatch(link)
	if m == nil {
		return "", nil
	}
	u, err := url.Parse(m[1])
	if err != nil {
		return "", errors.New("advisory: Link header malformed")
	}
	after := u.Query().Get("after")
	if !cursorRe.MatchString(after) {
		return "", errors.New("advisory: Link cursor malformed")
	}
	return after, nil
}

func (c Client) get(ctx context.Context, u string, accept string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", accept)
	// The GitHub token goes to the GitHub API and nowhere else, the registries' token endpoints included.
	if strings.HasPrefix(u, c.Sources.GitHubAPI+"/") {
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, nil, errors.New("advisory: source unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxSource+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(raw) > MaxSource {
		return nil, nil, fmt.Errorf("advisory: source answered %d", resp.StatusCode)
	}
	return raw, resp.Header, nil
}

// FetchAdvisories reads every published advisory of the Envoy repository, following the cursor pages.
func (c Client) FetchAdvisories(ctx context.Context) ([]Advisory, error) {
	return c.FetchRepoAdvisories(ctx, envoyRepo)
}

// FetchRepoAdvisories reads every advisory published in one repository.
func (c Client) FetchRepoAdvisories(ctx context.Context, repo string) ([]Advisory, error) {
	return c.advisoryPages(ctx, advisoriesPath(repo), url.Values{"per_page": {"100"}, "state": {"published"}})
}

// FetchPackageAdvisories reads the reviewed advisories of GitHub's advisory database that affect any of the packages.
// Some projects publish there and not in their own repository.
func (c Client) FetchPackageAdvisories(ctx context.Context, packages []string) ([]Advisory, error) {
	return c.advisoryPages(ctx, databasePath, url.Values{"per_page": {"100"}, "affects": {strings.Join(packages, ",")}})
}

func (c Client) advisoryPages(ctx context.Context, path string, q url.Values) ([]Advisory, error) {
	var all []Advisory
	after := ""
	for page := 0; page < maxPages; page++ {
		if after != "" {
			q.Set("after", after)
		}
		raw, h, err := c.get(ctx, c.Sources.GitHubAPI+path+"?"+q.Encode(), "application/vnd.github+json")
		if err != nil {
			return nil, err
		}
		as, err := ParseAdvisories(string(raw))
		if err != nil {
			return nil, err
		}
		all = append(all, as...)
		if after, err = nextCursor(h.Get("Link")); err != nil {
			return nil, err
		}
		if after == "" {
			return all, nil
		}
	}
	return nil, errors.New("advisory: too many advisory pages")
}

// FetchReleases reads the 100 most recent Envoy releases, enough to see every supported line and its last fixes.
func (c Client) FetchReleases(ctx context.Context) ([]Release, error) {
	return c.FetchRepoReleases(ctx, envoyRepo)
}

// FetchRepoReleases reads the 100 most recent releases of one repository.
func (c Client) FetchRepoReleases(ctx context.Context, repo string) ([]Release, error) {
	raw, _, err := c.get(ctx, c.Sources.GitHubAPI+releasesPath(repo)+"?per_page=100", "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	return ParseReleases(string(raw))
}

var tagRe = regexp.MustCompile(`^(?:distroless-)?v\d{1,4}\.\d{1,4}\.\d{1,4}$`)

// ResolveDigest asks the image registry for the digest of envoyproxy/envoy:<tag> (the index digest for a multi-arch
// image, as crane digest gives). It reads a pull token anonymously; nothing is sent besides the fixed scope.
func (c Client) ResolveDigest(ctx context.Context, tag string) (string, error) {
	if !tagRe.MatchString(tag) {
		return "", errors.New("advisory: tag malformed")
	}
	return c.ResolveImage(ctx, EnvoyImage, tag)
}

var (
	imageRe    = regexp.MustCompile(`^[a-z0-9]+([._-]+[a-z0-9]+|/[a-z0-9]+)*$`)
	imageTagRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

// registryOf splits an image name into its registry and the repository inside it. A name whose first part is a host
// that is not in the table is refused: the lockfile cannot send the watch to a new place.
func (c Client) registryOf(image string) (Registry, string, error) {
	if !imageRe.MatchString(image) {
		return Registry{}, "", errors.New("advisory: image name malformed")
	}
	host, rest, nested := strings.Cut(image, "/")
	if nested && strings.Contains(host, ".") {
		r, ok := c.Sources.Registries[host]
		if !ok {
			return Registry{}, "", fmt.Errorf("advisory: registry %s is not in the table", host)
		}
		return r, rest, nil
	}
	if !nested {
		image = "library/" + image
	}
	return Registry{c.Sources.RegistryAuth + "/token", c.Sources.Registry, "registry.docker.io"}, image, nil
}

// ResolveImage asks the registry of image for the digest its tag points to now.
func (c Client) ResolveImage(ctx context.Context, image, tag string) (string, error) {
	if !imageTagRe.MatchString(tag) {
		return "", errors.New("advisory: tag malformed")
	}
	reg, repo, err := c.registryOf(image)
	if err != nil {
		return "", err
	}
	q := url.Values{"service": {reg.Service}, "scope": {"repository:" + repo + ":pull"}}
	raw, _, err := c.get(ctx, reg.Auth+"?"+q.Encode(), "application/json")
	if err != nil {
		return "", err
	}
	o, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return "", errors.New("advisory: registry token malformed")
	}
	token, err := str(o, "token", true)
	if err != nil {
		return "", errors.New("advisory: registry token malformed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead,
		reg.API+"/v2/"+repo+"/manifests/"+tag, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", strings.Join([]string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", "))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.http().Do(req)
	if err != nil {
		return "", errors.New("advisory: registry unreachable")
	}
	_ = resp.Body.Close()
	d := resp.Header.Get("Docker-Content-Digest")
	if resp.StatusCode != http.StatusOK || !digestRe.MatchString(d) {
		return "", fmt.Errorf("advisory: registry answered %d for %s:%s", resp.StatusCode, image, tag)
	}
	return d, nil
}
