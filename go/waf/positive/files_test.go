// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"fmt"
	"strings"
	"testing"
)

const products = "/assets/public/images/products/"

// siteFiles is a learning window with a static tree, an API and a tree with one directory per user.
func siteFiles() []Request {
	return []Request{
		get(products + "apple.jpg"), get(products + "banana.png"), get(products + "sem%20nome.jpg"),
		get("/assets/public/images/uploads/a.jpg"), get("/assets/public/images/icons/a.svg"),
		get("/rest/products/12/reviews"), get("/rest/products/search"), get("/rest/files/a.pdf"),
		get("/media/1001/foto.jpg"), get("/media/1002/foto.jpg"),
		get("/docs/v1.2/index.html"), get("/docs/v1.2/"),
	}
}

// PMT-31: a file type a static directory never served is refused; a new file of a known type passes (BK-PM36,
// BK-PM37, ST-1362).
func TestUnknownFileType(t *testing.T) {
	m := learned(siteFiles()...)
	for p, want := range map[string]string{
		products + "laranja.jpg":     "", // a new product
		products + "FOTO.JPG":        "", // the same type in capitals
		products + "foto%2Ejpg":      "", // the dot percent-encoded
		products + "foto.min.vb.png": "",
		products + "foto.jpg?v=2":    ReasonName, // an unknown parameter, as before
		products + "part.stl":        ReasonFile,
		products + "PART.STL":        ReasonFile,
		products + "part%2Estl":      ReasonFile,
		products + "part%2e%73tl":    ReasonFile,
		products + "part%252Estl":    ReasonFile, // encoded twice: a name with no extension
		products + "foto.jpg.stl":    ReasonFile, // two extensions: the last one decides
		products + "foto.jpg.bak":    ReasonFile,
		products + "main.tf":         ReasonFile,
		products + "README":          ReasonFile, // no extension
		products + "foto.":           ReasonFile,
		products + ".htaccess":       ReasonFile,
		products:                     ReasonFile, // the directory listing
		products + "a.svg":           ReasonFile, // known in the route, not in this directory
		"/docs/v1.2/setup.html":      "",
		"/docs/v1.2/dump.sql":        ReasonFile,
	} {
		got := codes(m.Judge(ex.Extract(get(p))))
		if want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

// PMT-31: a directory never seen takes the types its route served; a directory that answers names that are not files
// is not judged by file type.
func TestFileTypeElsewhere(t *testing.T) {
	m := learned(siteFiles()...)
	for p, refused := range map[string]bool{
		"/assets/public/images/banners/a.jpg": false,
		"/assets/public/images/banners/a.stl": true,
		"/media/1003/foto.jpg":                false, // one directory per user is one directory
		"/media/1003/foto.stl":                true,
		"/rest/products/other":                false,
		"/rest/products/a.stl":                false, // "search" was learned here: a resource, not a file
	} {
		got := codes(m.Judge(ex.Extract(get(p))))
		if strings.Contains(got, ReasonFile) != refused {
			t.Errorf("%s: %q, refused by file type should be %v", p, got, refused)
		}
	}
	up := learned(append(siteFiles(), post(products+"x", "application/json", `{"a":1}`))...)
	if got := codes(up.Judge(ex.Extract(post(products+"y.stl", "application/json", `{"a":1}`)))); strings.Contains(got, ReasonFile) {
		t.Errorf("a write judged as a file: %q", got)
	}
}

// PMT-32: a model, or a learning log, from before the file types neither refuses every file nor passes for one that
// judges them: it says so (BK-PM38, ST-1363).
func TestModelWithoutFileTypes(t *testing.T) {
	old := New()
	for _, r := range siteFiles() {
		s := ex.Extract(r)
		line, ok := ShapeLine("r1", s)
		if !ok {
			t.Fatal("no line")
		}
		// What the version before wrote: the same line without the new fields.
		i, j := strings.Index(line, `"dir":`), strings.Index(line, `"invalid":`)
		_, back, ok := ParseShapeLine(line[:i] + line[j:])
		if !ok || back.Files || back.Dir != "" {
			t.Fatalf("old line: %v %+v", ok, back)
		}
		old.Learn(back)
	}
	raw, err := old.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "file_types") {
		t.Error("an old model carries the mark")
	}
	m, err := Parse(raw)
	if err != nil || m.FileTypes {
		t.Fatalf("old model: %v %v", m, err)
	}
	for _, p := range []string{products + "laranja.jpg", products + "part.stl"} {
		if got := codes(m.Judge(ex.Extract(get(p)))); got != "" {
			t.Errorf("%s in an old model: %q", p, got)
		}
	}
	if got := codes(m.Judge(ex.Extract(get("/admin/x")))); got != ReasonRoute {
		t.Errorf("the rest of an old model stopped judging: %q", got)
	}
	// One old shape among new ones, in either order, and the model is an old one.
	oldShape, newShape := ex.Extract(get(products+"a.jpg")), ex.Extract(get(products+"a.jpg"))
	oldShape.Files, oldShape.Dir, oldShape.Ext = false, "", ""
	for _, order := range [][]Shape{{oldShape, newShape}, {newShape, oldShape}, {newShape, oldShape, newShape}} {
		mixed := New()
		for _, s := range order {
			mixed.Learn(s)
		}
		if mixed.FileTypes {
			t.Error("a mixed learning log counts as complete")
		}
	}
	a, b := learned(siteFiles()...), New()
	b.Learn(oldShape)
	if Corroborate([]*Model{a, b}, 1).FileTypes || !Corroborate([]*Model{a, a}, 1).FileTypes {
		t.Error("one source without file types must mark the whole model")
	}
}

// PMT-32: the file types survive the learning log and the model file, carry no name of a file, and a malformed field
// is refused.
func TestFileTypesRoundTrip(t *testing.T) {
	s := ex.Extract(get(products + "segredo.jpg"))
	line, _ := ShapeLine("r1", s)
	if strings.Contains(line, "segredo") || strings.Contains(line, "products") || strings.Contains(line, "jpg") {
		t.Errorf("the line names the file: %s", line)
	}
	if _, back, ok := ParseShapeLine(line); !ok || back.Dir != s.Dir || back.Ext != s.Ext || !back.Static || !back.Files {
		t.Fatalf("line round trip: %+v", back)
	}
	raw, err := learned(siteFiles()...).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(raw)
	if err != nil || !m.FileTypes {
		t.Fatalf("model round trip: %v", err)
	}
	if got := codes(m.Judge(ex.Extract(get(products + "part.stl")))); got != ReasonFile {
		t.Errorf("after the round trip: %q", got)
	}
	for _, bad := range []string{`"file_types":1`, `"file_types":"true"`} {
		if _, err := Parse([]byte(`{"format":"` + Format + `",` + bad + `,"sites":{}}`)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := Parse([]byte(strings.Replace(string(raw), `"files":{`, `"files":[],"x":{`, 1))); err == nil {
		t.Error("files of another type accepted")
	}
}

// PMT-33: fewer than k sources teach no file type and cannot turn the check off for a directory (BK-PM20, BK-PM21).
func TestFileTypesNeedSources(t *testing.T) {
	bad := learned(append(siteFiles(), get(products+"x.stl"), get(products+"noextension"))...)
	honest := []*Model{learned(siteFiles()...), learned(siteFiles()...), learned(siteFiles()...)}
	one := Corroborate(append(honest, bad), 2)
	two := Corroborate(append(honest, bad, bad), 2)
	for _, p := range []string{products + "part.stl", products + "README"} {
		if got := codes(one.Judge(ex.Extract(get(p)))); got != ReasonFile {
			t.Errorf("%s taught by one source: %q", p, got)
		}
		if got := codes(two.Judge(ex.Extract(get(p)))); got != "" {
			t.Errorf("%s taught by two sources: %q", p, got)
		}
	}
	if got := codes(one.Judge(ex.Extract(get(products + "laranja.jpg")))); got != "" {
		t.Errorf("known type: %q", got)
	}
}

// oldLine is what the version before the file types logged for the same request.
func oldLine(line string) string {
	i, j := strings.Index(line, `"dir":`), strings.Index(line, `"invalid":`)
	return line[:i] + line[j:]
}

// learnLog is one round of positive-learn over a journal: each line with its source.
func learnLog(t *testing.T, p Policy, log [][2]string) (*Model, *Model) {
	t.Helper()
	by, plain := NewSourceLearner(), NewLearner()
	for _, l := range log {
		_, s, ok := ParseShapeLine(l[0])
		if !ok {
			t.Fatalf("line refused: %s", l[0])
		}
		by.Add(s, l[1])
		plain.Add(s, l[1])
	}
	a, err := by.Finish(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := plain.Finish(p)
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

// PMT-35: after an update the journal has lines from before the file types. They keep teaching everything else, and
// the files are judged only when the new lines, by themselves, reach the volume a model needs (BK-PM38, ST-1363).
func TestFileTypesAfterAnUpdate(t *testing.T) {
	p := DefaultPolicy()
	p.MinLearnedRequests, p.MinLearnedSources, p.MaxLearnedShare, p.MinItemSources = 1000, 10, 0.2, 3
	line := func(path string) string {
		l, ok := ShapeLine("r1", ex.Extract(get(path)))
		if !ok {
			t.Fatal("no line")
		}
		return l
	}
	jpg, search := line(products+"apple.jpg"), line("/rest/search")
	log := func(n, sources int, l string) (out [][2]string) {
		for i := 0; i < n; i++ {
			out = append(out, [2]string{l, fmt.Sprint("s", i%sources)})
		}
		return out
	}
	old := append(log(1500, 15, oldLine(jpg)), log(1500, 15, oldLine(search))...)
	forged := strings.Replace(oldLine(jpg), `"invalid":`, `"files":true,"invalid":`, 1)
	stray := strings.Replace(line("/x"), `"dir":""`, `"dir":"0123456789abcdef"`, 1)
	for name, c := range map[string]struct {
		log        [][2]string
		judged     bool
		n, sources int
	}{
		"only old lines":                    {old, false, 0, 0},
		"only new lines":                    {log(1000, 10, jpg), true, 1000, 10},
		"mixed, below the volume":           {append(log(999, 10, jpg), old...), false, 999, 10},
		"mixed, below the sources":          {append(log(1008, 9, jpg), old...), false, 1008, 9},
		"mixed, one source above its share": {append(append(log(1000, 10, jpg), log(200, 1, jpg)...), old...), false, 1200, 10},
		"mixed, enough":                     {append(log(1000, 10, jpg), old...), true, 1000, 10},
		"enough, then old lines":            {append(append([][2]string{}, old...), log(1000, 10, jpg)...), true, 1000, 10},
		"marked, without the fields":        {append(log(1000, 10, forged), old...), false, 0, 0},
		"marked as text":                    {append(log(1000, 10, strings.Replace(jpg, `"files":true`, `"files":"true"`, 1)), old...), false, 0, 0},
		"hash of another form":              {append(log(1000, 10, strings.Replace(jpg, `"dir":"`, `"dir":"x`, 1)), old...), false, 0, 0},
		"fields its route does not have":    {append(log(1000, 10, stray), old...), false, 0, 0},
		"unknown field of a later version":  {append(log(1000, 10, strings.Replace(jpg, `"files":true`, `"files":true,"later":{"a":1}`, 1)), old...), true, 1000, 10},
	} {
		a, b := learnLog(t, p, c.log)
		for which, m := range map[string]*Model{"by source": a, "plain": b} {
			if m.FileTypes != c.judged || m.FilesLearned != c.n || m.FilesSources != c.sources {
				t.Errorf("%s, %s: judged=%t from %d requests and %d sources, want %t %d %d", name, which, m.FileTypes, m.FilesLearned, m.FilesSources, c.judged, c.n, c.sources)
			}
			// what the alarm says goes away exactly when a file is really refused, also after the file round trip
			raw, err := m.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			back, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			refused := strings.Contains(codes(back.Judge(ex.Extract(get(products+"part.stl")))), ReasonFile)
			if refused != c.judged || (back.FilesPending(p) == "") != refused {
				t.Errorf("%s, %s: refused=%t pending=%q", name, which, refused, back.FilesPending(p))
			}
			if want := fmt.Sprintf("file types from %d of 1000 requests and %d of 10 sources, none above 20%%", c.n, c.sources); !c.judged && back.FilesPending(p) != want {
				t.Errorf("%s, %s: pending %q, want %q", name, which, back.FilesPending(p), want)
			}
		}
	}
	// what only the old lines taught stays: the rest of the model does not start over
	m, _ := learnLog(t, p, append(log(1000, 10, jpg), old...))
	if got := codes(m.Judge(ex.Extract(get("/rest/search")))); got != "" {
		t.Errorf("learned before the update, refused after it: %q", got)
	}
}
