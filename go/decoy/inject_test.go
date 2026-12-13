// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"bytes"
	"strings"
	"testing"
)

const page = `<!doctype html>
<html><head><meta charset="utf-8"><title>Conta</title>
<script integrity="sha384-abc" src="/app.js"></script>
<script>var s = "</body>"; // not the end</script></head>
<body class="x">
<!-- </body> in a comment -->
<template><form method="post"><input name="t"></form></template>
<form method="POST" action="/app/settings"><input type="text" name="email"><input type="hidden" name="csrf" value="1"></form>
<p>Olá</p>
</body></html>`

func testPlan() Plan {
	return Plan{LinkPath: "/admin/export/aaaaaaaaaaaaaaaaaaaaaaaaaa", LinkText: "Admin", CommentPath: "/ops/sync/bbbbbbbbbbbbbbbbbbbbbbbbbb",
		Field: "is_admin", FieldValue: "false", Credential: "svc_cccccccccccccccccccccccccc", CredTag: "api key"}
}

// removeInserted takes the inserted fragments out again; what is left must be the original byte for byte.
func removeInserted(t *testing.T, out []byte, p Plan) []byte {
	t.Helper()
	frags := []string{
		`<a href="` + p.LinkPath + `" hidden aria-hidden="true" tabindex="-1" rel="nofollow noopener">` + p.LinkText + `</a>`,
		`<input type="hidden" name="` + p.Field + `" value="` + p.FieldValue + `">`,
		"<!-- " + p.CredTag + ": " + p.Credential + " -->",
	}
	for _, s := range commentStyles {
		frags = append(frags, "<!-- "+strings.Replace(s, "%s", p.CommentPath, 1)+" -->")
	}
	for _, f := range frags {
		out = bytes.Replace(out, []byte(f), nil, 1)
	}
	return out
}

func TestInjectOnlyAppends(t *testing.T) {
	p := testPlan()
	in := Inject([]byte(page), p, Limits{})
	if in.Reason != "" {
		t.Fatalf("passthrough: %s", in.Reason)
	}
	if len(in.Inserted) != 4 {
		t.Fatalf("inserted %v", in.Inserted)
	}
	if got := removeInserted(t, in.Body, p); !bytes.Equal(got, []byte(page)) {
		t.Fatalf("original bytes changed (BK-Y11):\n%s", got)
	}
	out := string(in.Body)
	// the field goes into the real POST form, not the one inside <template>
	if !strings.Contains(out, `action="/app/settings"><input type="hidden" name="is_admin" value="false">`) {
		t.Fatalf("field not in the real form:\n%s", out)
	}
	// link and credential before the real </body>, not the one in the script or the comment
	if !strings.Contains(out, `Admin</a><!-- api key: svc_`) || !strings.HasSuffix(out, " --></body></html>") {
		t.Fatalf("link not before </body>:\n%s", out)
	}
	if !strings.Contains(out, `<body class="x"><!-- `) {
		t.Fatalf("comment not after <body>:\n%s", out)
	}
	// nothing that executes, loads or needs a CSP change (BK-Y11, BK-Y12)
	added := strings.TrimPrefix(out, "")
	for _, bad := range []string{"style=", "onclick", "onload", "<img", "<iframe"} {
		if strings.Count(added, bad) != strings.Count(page, bad) {
			t.Fatalf("inserted %q", bad)
		}
	}
	if strings.Count(out, "<script") != strings.Count(page, "<script") {
		t.Fatal("inserted a script")
	}
	if !strings.Contains(out, `sha384-abc`) {
		t.Fatal("SRI attribute changed")
	}
	if len(in.Fields) < 3 {
		t.Fatalf("form field names not learned: %v", in.Fields)
	}
}

func TestInjectPassthrough(t *testing.T) {
	p := testPlan()
	cases := map[string]struct {
		doc    string
		reason string
	}{
		"no body close":  {`<html><body><p>x`, ReasonNoBody},
		"fragment":       {`<p>hello</p>`, ReasonNoBody},
		"frameset":       {`<html><frameset><frame src="a"></frameset></html>`, ReasonFrameset},
		"utf16":          {"\xff\xfe<\x00h\x00", ReasonCharset},
		"nul":            {"<html>\x00<body></body>", ReasonCharset},
		"deep":           {`<html><body>` + strings.Repeat("<div>", 600) + `</body>`, ReasonTooDeep},
		"empty document": {``, ReasonNoBody},
	}
	for name, c := range cases {
		in := Inject([]byte(c.doc), p, Limits{})
		if in.Reason != c.reason || !bytes.Equal(in.Body, []byte(c.doc)) {
			t.Errorf("%s: reason %q want %q, body changed=%v", name, in.Reason, c.reason, !bytes.Equal(in.Body, []byte(c.doc)))
		}
	}
	big := `<html><body>` + strings.Repeat("x", 100) + `</body></html>`
	if in := Inject([]byte(big), p, Limits{MaxBytes: 50}); in.Reason != ReasonTooLarge {
		t.Fatalf("too large: %q", in.Reason)
	}
	if in := Inject([]byte(`<html><body></body></html>`), Plan{}, Limits{}); in.Reason != ReasonNothing {
		t.Fatalf("empty plan: %q", in.Reason)
	}
}

func TestInjectSkipsFieldWhenNameExistsOrMultipart(t *testing.T) {
	p := testPlan()
	doc := `<html><body><form method="post"><input name="IS_ADMIN"></form></body></html>`
	if in := Inject([]byte(doc), p, Limits{}); strings.Contains(string(in.Body), `type="hidden" name="is_admin"`) {
		t.Fatal("field name already in the page")
	}
	doc = `<html><body><form method="post" enctype="multipart/form-data"><input name="f"></form><form><input name="q"></form></body></html>`
	in := Inject([]byte(doc), p, Limits{})
	if strings.Contains(string(in.Body), `name="is_admin"`) {
		t.Fatal("field inserted into a multipart or GET form")
	}
	if in.Reason != "" || len(in.Inserted) != 3 {
		t.Fatalf("the other decoys still go in: %q %v", in.Reason, in.Inserted)
	}
}

func FuzzInject(f *testing.F) {
	for _, s := range []string{page, `<html><body></body></html>`, `<body><form method=post></form></body>`, `<!--`, `<script></body>`,
		`<html><body><textarea></body></textarea></body>`, "<body\x00>", `<body><form method="post"><select name=a></form></body>`} {
		f.Add([]byte(s))
	}
	p := testPlan()
	f.Fuzz(func(t *testing.T, doc []byte) {
		in := Inject(doc, p, Limits{MaxBytes: 1 << 16, MaxDepth: 64})
		if in.Reason != "" {
			if !bytes.Equal(in.Body, doc) {
				t.Fatal("passthrough changed the body")
			}
			return
		}
		if !bytes.Equal(removeInserted(t, in.Body, p), doc) {
			t.Fatalf("not append-only for %q", doc)
		}
	})
}
