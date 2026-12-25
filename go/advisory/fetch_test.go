// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisory

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const advPage = `[{"ghsa_id":"%s","published_at":"2026-10-23T16:03:27Z","severity":"high",
 "vulnerabilities":[{"package":{"ecosystem":"envoy proxy","name":"Envoy"},"vulnerable_version_range":"<1.40.0","patched_versions":"1.36.12"}]}]`

// BK-EX61: pages follow only the cursor; a Link that names another host still sends the next request to the fixed
// endpoint. The token goes only in the Authorization header.
func TestFetchAdvisoriesPages(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RequestURI())
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("authorization %q", r.Header.Get("Authorization"))
		}
		switch r.URL.Query().Get("after") {
		case "":
			w.Header().Set("Link", `<https://evil.example.com/steal?after=Y3Vyc29yOnYyOpHNIjo%3D&per_page=100>; rel="next"`)
			_, _ = w.Write([]byte(strings.Replace(advPage, "%s", "GHSA-3wvj-j6qm-62mr", 1)))
		case "Y3Vyc29yOnYyOpHNIjo=":
			_, _ = w.Write([]byte(strings.Replace(advPage, "%s", "GHSA-47vj-9r25-wv5j", 1)))
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer srv.Close()
	c := Client{HTTP: srv.Client(), Sources: Sources{GitHubAPI: srv.URL}, Token: "tok"}
	as, err := c.FetchAdvisories(context.Background())
	if err != nil || len(as) != 2 || as[1].ID != "GHSA-47vj-9r25-wv5j" {
		t.Fatalf("advisories %v %v", as, err)
	}
	if len(seen) != 2 || !strings.HasPrefix(seen[1], advisoriesPath(envoyRepo)+"?") {
		t.Fatalf("requests %v", seen)
	}
}

// ST-770: a source that changed, answered badly or tried to send the watch elsewhere is an error, never silence.
func TestFetchRefuses(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"status": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
		"cursor": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Link", `<https://api.github.com/x?after=a%20b>; rel="next"`)
			_, _ = w.Write([]byte("[]"))
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example.com/", http.StatusFound)
		},
		"not json": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
	} {
		srv := httptest.NewServer(h)
		c := Client{HTTP: srv.Client(), Sources: Sources{GitHubAPI: srv.URL}}
		if _, err := c.FetchAdvisories(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		srv.Close()
	}
}

func TestFetchReleasesAndDigest(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == releasesPath(envoyRepo):
			_, _ = w.Write([]byte(`[{"tag_name":"v1.36.13","published_at":"2026-10-12T17:12:19Z","body":"x"}]`))
		case r.URL.Path == "/token":
			if r.URL.Query().Get("scope") != "repository:envoyproxy/envoy:pull" {
				t.Errorf("scope %q", r.URL.Query().Get("scope"))
			}
			_, _ = w.Write([]byte(`{"token":"t1","access_token":"t1","expires_in":300}`))
		case r.Method == http.MethodHead && r.URL.Path == "/v2/envoyproxy/envoy/manifests/distroless-v1.36.14":
			if r.Header.Get("Authorization") != "Bearer t1" {
				t.Errorf("registry authorization %q", r.Header.Get("Authorization"))
			}
			w.Header().Set("Docker-Content-Digest", digest)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := Client{HTTP: srv.Client(), Sources: Sources{GitHubAPI: srv.URL, RegistryAuth: srv.URL, Registry: srv.URL}}
	rs, err := c.FetchReleases(context.Background())
	if err != nil || len(rs) != 1 {
		t.Fatalf("releases %v %v", rs, err)
	}
	d, err := c.ResolveDigest(context.Background(), "distroless-v1.36.14")
	if err != nil || d != digest {
		t.Fatalf("digest %q %v", d, err)
	}
	if _, err := c.ResolveDigest(context.Background(), "v1.36.99"); err == nil {
		t.Fatal("missing tag resolved")
	}
	if _, err := c.ResolveDigest(context.Background(), "../../x"); err == nil {
		t.Fatal("malformed tag accepted")
	}
}
