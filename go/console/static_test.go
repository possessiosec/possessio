// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// What a sensor sent reaches the page only as text (ST-371): the interface
// never writes markup from data, and has no inline script for the CSP to allow.
func TestInterfaceWritesNoMarkup(t *testing.T) {
	for _, f := range []string{"static/app.js", "static/i18n.js", "static/profile-diff.js"} {
		b, err := static.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{".innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s uses %s", f, bad)
			}
		}
	}
	idx, _ := static.ReadFile("static/index.html")
	if regexp.MustCompile(`<script(?:\s[^>]*)?>[^<]+</script>`).Match(idx) || strings.Contains(string(idx), " on") && regexp.MustCompile(`\son[a-z]+=`).Match(idx) {
		t.Error("inline script or handler in index.html")
	}
}

// Every interface string exists in English and in Brazilian Portuguese.
func TestTranslationsComplete(t *testing.T) {
	b, _ := static.ReadFile("static/i18n.js")
	s := string(b)
	i := strings.Index(s, "'pt-BR': {")
	if i < 0 {
		t.Fatal("no pt-BR block")
	}
	key := regexp.MustCompile(`(?m)(?:^|[{,]\s*)'?([a-zA-Z0-9.\-_]+)'?\s*:\s*['"]`)
	keys := func(block string) map[string]bool {
		m := map[string]bool{}
		for _, k := range key.FindAllStringSubmatch(block, -1) {
			m[k[1]] = true
		}
		return m
	}
	en, pt := keys(s[:i]), keys(s[i:])
	if len(en) < 100 {
		t.Fatalf("only %d keys found", len(en))
	}
	for k := range en {
		if !pt[k] {
			t.Errorf("pt-BR lacks %s", k)
		}
	}
	for k := range pt {
		if !en[k] {
			t.Errorf("en lacks %s", k)
		}
	}
	for _, sc := range Screens() {
		if !en["screen."+sc.ID] || !en["group."+sc.Group] {
			t.Errorf("screen %s has no title or group string", sc.ID)
		}
	}
}

// Every unavailable screen says why it is off, and no available one carries a reason.
func TestUnavailableScreensSayWhy(t *testing.T) {
	off := 0
	for _, sc := range Screens() {
		switch {
		case !sc.Available && sc.Reason == "":
			t.Errorf("screen %s is unavailable with no reason", sc.ID)
		case sc.Available && sc.Reason != "":
			t.Errorf("screen %s is available but carries a reason", sc.ID)
		}
		if !sc.Available {
			off++
		}
	}
	if off != len(unavailableReason) {
		t.Errorf("%d unavailable screens, %d reasons: the table is stale", off, len(unavailableReason))
	}
}

// The console's code and texts describe the product as it is: none of the
// phrases of tools/ci/public-text.txt (decision history, decision dates,
// authors, internal cards) may come back.
func TestNoDecisionHistoryInConsole(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tools", "ci", "public-text.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var res []*regexp.Regexp
	for _, l := range strings.Split(string(raw), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			res = append(res, regexp.MustCompile("(?i)"+l))
		}
	}
	if len(res) < 10 {
		t.Fatalf("only %d phrases in the list", len(res))
	}
	files, _ := filepath.Glob("*.go")
	st, _ := filepath.Glob(filepath.Join("static", "*"))
	for _, f := range append(files, st...) {
		b, err := os.ReadFile(filepath.Clean(f))
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range res {
			if m := re.Find(b); m != nil {
				t.Errorf("%s: %q (tools/ci/public-text.txt)", f, m)
			}
		}
	}
}
