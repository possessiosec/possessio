// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
)

// edgeMatches is what Envoy does with a route's safe_regex: the whole :path, without the query, against RE2. Envoy
// normalizes the path before (normalize_path: true decodes %2e and resolves dot segments; merge_slashes: false keeps
// //), so the cases below are written as they arrive at the route.
func edgeMatches(path string) bool {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return reSecret.MatchString(path)
}

// BK-TRAP24, ST-1187, ST-1200: with a decoy name in jail the edge diverts sensitive files also with the route in
// observation. That is coherent with the monitor mode only because nothing a real page serves matches: a mistake would
// hide a legitimate file from a customer. SQL injection, scanners and forced sign-in stay with the WAF and the limits.
func TestSecretPatternDivertsOnlySensitiveFiles(t *testing.T) {
	divert := []string{
		"/.env", "/.ENV", "/.Env.Local", "/.env.local", "/.env.production", "/.env.production.local", "/.env.example",
		"/.env.bak", "/.env.backup", "/.env.old", "/.env.save", "/.env.dist", "/.env.staging", "/api/.env", "/node_modules/.env",
		"/.envrc", "/docs/.envrc", "//.env", "/foo/..;/.env", "/static/..;/.git/config",
		"/.git", "/.git/", "/.git/config", "/.git/HEAD", "/app/.git/index", "/.GIT/config", "/.svn/entries", "/.hg/store",
		"/.bzr/branch-format", "/.aws/credentials", "/.ssh/id_rsa", "/id_ed25519", "/keys/id_rsa", "/.htpasswd",
		"/.git-credentials", "/.npmrc", "/.pgpass", "/.DS_Store", "/img/.DS_Store", "/wp-config.php.bak", "/wp-config.php~",
		"/.wp-config.php.swp", "/blog/wp-config.php.old", "/config.php.orig",
		"/backup.zip", "/backups.tar.gz", "/www.tar", "/site.tgz", "/db.zip", "/data.zip", "/public_html.tar.gz",
		"/dump.sql", "/backup.sql", "/backup/db.sql", "/backups/site.zip", "/sql/prod.sql.gz", "/prod_2026.sql.gz", "/DB.SQL", "/.env?x=1",
	}
	keep := []string{
		// legitimate application paths that look close
		"/", "/static/.env.js", "/static/.env.json", "/assets/app.env.json", "/.env.css", "/.env.mjs", "/dist/.env.d.ts",
		"/env.js", "/environment", "/envs", "/.env/", "/api/backup-status", "/backups-ui", "/backup", "/docs/backup.html",
		"/download/dump-truck.png", "/git/config", "/git/", "/.github-pages", "/.github/workflows/ci.yml", "/.gitignore",
		"/.gitkeep", "/v1/.gitkeep", "/.well-known/security.txt", "/.well-known/acme-challenge/abc", "/config.php",
		"/wp-config.php", "/index.php", "/web.config", "/datasets/data.zip", "/themes/site.zip", "/downloads/backup.zip",
		"/docs/old.zip", "/exports/report.sql", "/static/backup/db.sql", "/backup/manual.pdf", "/reports/2026.sql/view", "/robots.txt", "/sitemap.xml", "/static/app.js",
		"/" + strings.Repeat("a", 2000) + ".sql/x",
		// SQL injection, scanners and forced sign-in: never diverted by the edge (the query never reaches the regex)
		"/vulnerabilities/sqli/?id=1'+OR+'1'='1&Submit=Submit", "/login.php?username=admin'--", "/item/1%27%20OR%201=1--",
		"/search?q=.env", "/search?q=/.git/config", "/download?file=../../.env", "/login.php", "/wp-login.php",
		"/xmlrpc.php", "/phpmyadmin/", "/admin", "/administrator/index.php", "/cgi-bin/test.cgi", "/etc/passwd",
		"/server-status", "/actuator/env", "/api/v1/users/1",
	}
	for _, p := range divert {
		if !edgeMatches(p) {
			t.Errorf("must go to the jail: %s", p)
		}
	}
	for _, p := range keep {
		if edgeMatches(p) {
			t.Errorf("must never be diverted (real page or WAF case): %.80s", p)
		}
	}
}

// BK-TRAP26, ST-1189: Envoy compiles safe_regex with RE2, which has no lookaround nor backreference, and refuses a
// program above re2.max_program_size.error_level. Go's regexp is the same dialect; its program is the proxy measured
// here (the RE2 one was smaller: 314 against 359 for the expression before BK-TRAP24). The edge allows 1000; above
// 500 here, measure the pinned Envoy again before raising this.
func TestSecretPatternIsPlainRE2(t *testing.T) {
	for _, bad := range []string{"(?=", "(?!", "(?<=", "(?<!", `\1`, `\2`, "(?P=", "*+", "++", "?+"} {
		if strings.Contains(SecretPathPattern, bad) {
			t.Errorf("RE2 refuses %q", bad)
		}
	}
	re, err := syntax.Parse(SecretPathPattern, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(prog.Inst); n > 500 {
		t.Fatalf("program of %d instructions: measure it on the pinned Envoy and raise the edge limit first", n)
	}
	if _, err := regexp.Compile(SecretPathPattern); err != nil {
		t.Fatal(err)
	}
}
