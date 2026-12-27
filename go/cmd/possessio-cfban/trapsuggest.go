// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

// possessio-cfban trap suggest (S-0066, BK-TRAP21): recognise the niche and the language of the protected
// applications and print decoy names that fit them, best first. It reads apps.env (names, public hosts, internal
// addresses), asks each application for its first page and a few of the links on it (from this server, with the Host
// the application expects; nothing leaves for the internet but the optional Cloudflare lookups) and, with -openapi,
// the API description. With the DNS token it also drops the names the zone already has. Nothing is written: the admin
// copies the chosen name into the console or into cloudflare-trap.env.

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/html"

	"possessiosec.com/possessio/go/applimit"
	"possessiosec.com/possessio/go/ban"
	"possessiosec.com/possessio/go/deceive/schema"
	deceivezone "possessiosec.com/possessio/go/deceive/zone"
)

const (
	suggestPageMax  = 1 << 20 // bytes read from each page
	suggestPages    = 5       // requests per application: the first page and up to 4 of its links
	suggestApps     = 8       // applications read
	suggestOpenAPI  = 4 << 20 // bytes of the OpenAPI file
	suggestPageWait = 5 * time.Second
)

var appLineRe = regexp.MustCompile(`^POSSESSIO_APP_([1-9][0-9]{0,2})_(NAME|HOST|BACKEND_HOST|UPSTREAM|PREFIX)=(.*)$`)

type suggestApp struct{ name, host, backendHost, upstream, prefix string }

func runTrapSuggest(args []string, stdout, stderr io.Writer) int {
	say := func(code int, f string, a ...any) int {
		w := stdout
		if code != 0 {
			w = stderr
		}
		_, _ = fmt.Fprintf(w, "possessio-cfban: trap suggest: "+f+"\n", a...)
		return code
	}
	fl := flag.NewFlagSet("possessio-cfban trap suggest", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var apps, env, banEnv, token, api, openapi, domain, langs string
	var n int
	var fetch bool
	fl.StringVar(&apps, "apps", "/etc/possessio/apps.env", "apps.env")
	fl.StringVar(&env, "env", ban.TrapEnv, "cloudflare-trap.env (zone, when it exists)")
	fl.StringVar(&banEnv, "ban", ban.EnvPath, "ban.env (zone, when cloudflare-trap.env does not exist)")
	fl.StringVar(&token, "token", ban.TrapAuth, "DNS token; when readable, names the zone already has are dropped")
	fl.StringVar(&api, "api", "", "Cloudflare API base (tests only)")
	fl.StringVar(&openapi, "openapi", "", "OpenAPI (JSON) of the application, optional")
	fl.StringVar(&domain, "domain", "", "domain of the zone (default: from Cloudflare, else from the application hosts)")
	fl.StringVar(&langs, "langs", os.Getenv("POSSESSIO_DECEIVE_LANGS"), "languages marked at install (auto or pt,en,...)")
	fl.IntVar(&n, "n", 5, "how many names (1..20)")
	fl.BoolVar(&fetch, "fetch", true, "read the first pages of the applications")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 || n < 1 || n > 20 {
		return 2
	}
	list, err := readApps(apps)
	if err != nil {
		return say(2, "%v", err)
	}
	clues := ban.TrapClues{Langs: deceivezone.ParseLangs(langs)}
	for _, a := range list {
		clues.AppNames = append(clues.AppNames, a.name)
		clues.AppHosts = append(clues.AppHosts, a.host)
	}
	if openapi != "" {
		raw, err := readCapped(openapi, suggestOpenAPI)
		if err != nil {
			return say(2, "%v", err)
		}
		if clues.Schema, err = schema.LoadOpenAPI(raw); err != nil {
			return say(2, "%s: %v", openapi, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pages := 0
	if fetch {
		for _, a := range list {
			pages += harvestApp(ctx, a, &clues, stderr)
		}
	}
	// zone: with the token, Cloudflare gives the domain and answers which names exist
	var taken func(string) (bool, error)
	zoneID := zoneOf(env, banEnv)
	if tok, err := ban.LoadToken(token); err == nil && zoneID != "" {
		c, err := ban.NewClient(zoneID, tok)
		if err != nil {
			return say(2, "%v", err)
		}
		if api != "" {
			if !strings.HasPrefix(api, "https://") && !strings.HasPrefix(api, "http://127.0.0.1:") {
				return say(2, "-api must be https:// (or http://127.0.0.1 in tests)")
			}
			c.API = api
		}
		name, err := c.ZoneName(ctx)
		if err != nil {
			return say(1, "zone: %v", err)
		}
		if domain != "" && !strings.EqualFold(domain, name) {
			return say(2, "-domain %s is not the zone %s", domain, name)
		}
		domain = name
		taken = func(h string) (bool, error) {
			r, err := c.Records(ctx, h)
			return len(r) > 0, err
		}
	} else {
		_, _ = fmt.Fprintln(stderr, "possessio-cfban: trap suggest: no DNS token or zone: names not checked against the zone")
	}
	if domain == "" {
		domain = ban.GuessDomain(clues.AppHosts)
	}
	s, err := ban.SuggestTrapNames(clues, domain, n, taken)
	if err != nil {
		return say(1, "%v", err)
	}
	from := map[string]string{"page": "the lang of the pages", "words": "the words of the applications"}[s.Why]
	_, _ = fmt.Fprintf(stdout, "# niche %s, language %s (from %s), %d page(s) read, %d application(s)\n", s.Sector, s.Lang, from, pages, len(list))
	for _, h := range s.Hosts {
		_, _ = fmt.Fprintln(stdout, h)
	}
	return 0
}

// readApps reads the application lines of apps.env (the rest is apps.sh's business).
func readApps(path string) ([]suggestApp, error) {
	raw, err := readSmall(path)
	if err != nil {
		return nil, err
	}
	by := map[int]*suggestApp{}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		m := appLineRe.FindStringSubmatch(strings.TrimRight(sc.Text(), "\r"))
		if m == nil {
			continue
		}
		i, ok := applimit.Index(m[1])
		if !ok {
			continue
		}
		a := by[i]
		if a == nil {
			a = &suggestApp{}
			by[i] = a
		}
		switch m[2] {
		case "NAME":
			a.name = m[3]
		case "HOST":
			a.host = strings.ToLower(m[3])
		case "BACKEND_HOST":
			a.backendHost = m[3]
		case "UPSTREAM":
			a.upstream = m[3]
		case "PREFIX":
			a.prefix = m[3]
		}
	}
	keys := make([]int, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Ints(keys) // apps.env order: APP_2 before APP_10
	var out []suggestApp
	for _, k := range keys {
		if a := by[k]; a.host != "" && len(out) < suggestApps {
			out = append(out, *a)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no application", path)
	}
	return out, nil
}

// harvestApp reads the first page of one application and up to suggestPages-1 of its own links. It never follows a
// redirect (a Location on the same application only adds a route) and never leaves the application's address.
func harvestApp(ctx context.Context, a suggestApp, c *ban.TrapClues, stderr io.Writer) int {
	base, err := url.Parse(a.upstream)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return 0
	}
	host := a.backendHost
	if host == "" {
		host = a.host
	}
	client := &http.Client{Timeout: suggestPageWait, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := a.prefix
	if !strings.HasPrefix(start, "/") {
		start = "/"
	}
	queue, seen, read := []string{start}, map[string]bool{start: true}, 0
	for tried := 0; len(queue) > 0 && tried < suggestPages; tried++ {
		p := queue[0]
		queue = queue[1:]
		page, err := fetchPage(ctx, client, base, host, p)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "possessio-cfban: trap suggest: %s%s: %v\n", a.name, p, err)
			continue
		}
		read++
		if page.lang != "" {
			c.PageLangs = append(c.PageLangs, page.lang)
		}
		c.Texts = append(c.Texts, page.texts...)
		for _, l := range page.links {
			c.Paths = append(c.Paths, l)
			if !seen[l] && len(seen) < 32 {
				seen[l] = true
				queue = append(queue, l)
			}
		}
	}
	return read
}

type harvested struct {
	lang  string
	texts []string
	links []string // paths on the same application
}

func fetchPage(ctx context.Context, client *http.Client, base *url.URL, host, path string) (harvested, error) {
	u := *base
	u.Path, u.RawQuery = path, ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return harvested{}, err
	}
	req.Host = host
	req.Header.Set("Accept", "text/html")
	resp, err := client.Do(req)
	if err != nil {
		return harvested{}, errors.New("not reachable from this server")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		var h harvested
		if p, ok := samePath(resp.Header.Get("Location"), host, base); ok {
			h.links = append(h.links, p)
		}
		return h, nil
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return harvested{}, fmt.Errorf("answer %d %s, not a page", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	return parsePage(io.LimitReader(resp.Body, suggestPageMax), host, base), nil
}

// parsePage keeps the lang attribute, the title, headings, link and button texts, the description and the paths of
// the links that stay on the application. Every fragment is a separate text, so a word counts when it shows up in
// two fragments (zone.NewFlavor drops words seen once and words only seen capitalised: names of people and brands).
func parsePage(r io.Reader, host string, base *url.URL) harvested {
	var h harvested
	z := html.NewTokenizer(r)
	keep := map[string]bool{"title": true, "h1": true, "h2": true, "h3": true, "a": true, "button": true, "label": true, "li": true}
	var cur strings.Builder
	depth, skip := 0, 0
	flush := func() {
		if t := strings.Join(strings.Fields(cur.String()), " "); len(t) > 2 && len(h.texts) < 400 {
			h.texts = append(h.texts, t)
		}
		cur.Reset()
	}
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			flush()
			return h
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			attrs := map[string]string{}
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				attrs[string(k)] = string(v)
			}
			switch tag {
			case "script", "style", "noscript", "template":
				if tt == html.StartTagToken {
					skip++
				}
			case "html":
				h.lang = strings.TrimSpace(attrs["lang"])
			case "meta":
				if n := strings.ToLower(attrs["name"] + attrs["property"]); n == "description" || n == "og:title" || n == "og:description" || n == "keywords" {
					cur.WriteString(attrs["content"])
					flush()
				}
			case "a", "form":
				ref := attrs["href"]
				if tag == "form" {
					ref = attrs["action"]
				}
				if p, ok := samePath(ref, host, base); ok && len(h.links) < 64 {
					h.links = append(h.links, p)
				}
			}
			if keep[tag] && tt == html.StartTagToken {
				flush()
				depth++
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			tag := string(name)
			if (tag == "script" || tag == "style" || tag == "noscript" || tag == "template") && skip > 0 {
				skip--
			}
			if keep[tag] && depth > 0 {
				flush()
				depth--
			}
		case html.TextToken:
			if skip == 0 && depth > 0 && cur.Len() < 512 {
				cur.Write(z.Text())
				cur.WriteByte(' ')
			}
		}
	}
}

// samePath returns the path of a link that stays on the application (relative, or absolute to its own host).
func samePath(ref, host string, base *url.URL) (string, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "#") {
		return "", false
	}
	u, err := url.Parse(ref)
	if err != nil {
		return "", false
	}
	if u.Scheme != "" || u.Host != "" {
		if (u.Scheme != "http" && u.Scheme != "https") || (!strings.EqualFold(u.Hostname(), host) && !strings.EqualFold(u.Host, base.Host)) {
			return "", false
		}
	}
	p := u.Path
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || len(p) > 200 {
		return "", false
	}
	return p, true
}

// zoneOf takes the zone id from cloudflare-trap.env, else from ban.env ("" when neither has one).
func zoneOf(trapEnv, banEnv string) string {
	if raw, err := readSmall(trapEnv); err == nil {
		if s, err := ban.ParseTrapEnv(string(raw)); err == nil {
			return s.Zone
		}
	}
	if s, err := readEnv(banEnv); err == nil {
		return s.Zone
	}
	return ""
}

// readCapped reads a file through os.Root on its directory, at most max bytes.
func readCapped(path string, max int64) ([]byte, error) {
	path = filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("%s: missing", path)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("%s: missing", path)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("%s: unreadable", path)
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return raw, nil
}
