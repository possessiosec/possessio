// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"fmt"
	"strings"
	"testing"
)

const (
	photos = "/assets/public/images/uploads/"
	// A real upload with combining marks between `[`, `$`, `(`, `)`, `$` and `]`. It has no composed form: NFC, NFD, NFKC
	// and NFKD of it are the same bytes.
	oddName = "my-rare-collectors-item!-[%CC%B2%CC%85$%CC%B2%CC%85(%CC%B2%CC%85-%CD%A1%C2%B0-%CD%9C%CA%96-%CD%A1%C2%B0%CC%B2%CC%85)%CC%B2%CC%85$%CC%B2%CC%85]-1572603645543.jpg"
)

// PMT-40: which requests can be learned as an exact file (BK-PM50, ST-1423).
func TestExactFileForm(t *testing.T) {
	for p, want := range map[string]bool{
		photos + oddName: true,
		photos + strings.ReplaceAll(oddName, "$", "%24"):   true,
		photos + "a$%C3%A9(x).PNG":                         true,
		photos + "a$e%CC%81(x).png":                        false, // the same name in NFD: an ASCII letter after the `$`
		photos + strings.ReplaceAll(oddName, "%", "%25"):   false, // encoded twice
		photos + strings.ReplaceAll(oddName, "$", "%2524"): false,
		photos + "a$%C3%A9%5C(x).png":                      false, // a backslash
		photos + "b%2Fa$%C3%A9(x).png":                     false, // an encoded slash
		photos + "a%00$%C3%A9(x).png":                      false,
		photos + "a$%C3%A9(x);.png":                        false,
		photos + "../a$%C3%A9(x).png":                      false,
		photos + "%2e%2e/a$%C3%A9(x).png":                  false,
		photos + "/a$%C3%A9(x).png":                        false, // an empty segment
		photos + oddName + ".":                             false, // a final dot: no type
		photos + "plain.jpg":                               false, // no `$`: an ordinary file
		photos + "a%CC%B2.jpg":                             false,
		photos + oddName + "?v=1":                          false,
		photos + oddName + "?":                             false,
		photos + oddName + "#x":                            false,
		photos + "a$x(id).jpg":                             false, // a variable with an ASCII name
		photos + "a$_GET(x).jpg":                           false,
		photos + "a$%C3%A9x(id).jpg":                       false, // one ASCII letter is enough
		photos + "a${x}(id).jpg":                           false,
		photos + "a$%20{x}(id).jpg":                        false,
		photos + "a$$x(id).jpg":                            false,
		photos + "a$%7F(id).jpg":                           false,
		photos + "a$%C3%A9$x(id).jpg":                      false, // the second one is not inert
		"/assets/$x(id)/a$%C3%A9(x).jpg":                   false, // neither is one in a directory
		photos + "a$%CC(x).jpg":                            false, // not UTF-8
		photos + "a$%C3%A9(x).php":                         false,
		photos + "a$%C3%A9(x).svg":                         false,
		photos + "a$%C3%A9(x).html":                        false,
		photos + "a$%C3%A9(x).jpg.php":                     false,
		photos + "a$%C3%A9(x)":                             false,
		"/a$%C3%A9(x).jpg":                                 false, // no directory
	} {
		if got := ex.Extract(get(p)).Exact != ""; got != want {
			t.Errorf("%s: exact %v, want %v", p, got, want)
		}
	}
	r := get(photos + oddName)
	r.Method = "POST"
	if ex.Extract(r).Exact != "" {
		t.Error("a POST is an exact file")
	}
	r.Method, r.Body = "GET", []byte("x")
	if ex.Extract(r).Exact != "" {
		t.Error("a request with a body is an exact file")
	}
	for _, p := range []string{strings.ReplaceAll(oddName, "$", "%24"), strings.ReplaceAll(oddName, "%CC", "%cc")} {
		if ex.Extract(get(photos+oddName)).Exact == ex.Extract(get(photos+p)).Exact {
			t.Errorf("%s: another encoding is the same file", p)
		}
	}
}

// exactLearner has the ordinary files of the directory from five sources and the odd one from the first n.
func exactLearner(t *testing.T, n int) *Model {
	t.Helper()
	l := NewSourceLearner()
	for i := range 5 {
		src := fmt.Sprintf("198.51.100.%d", i)
		for _, p := range []string{photos + "a.jpg", photos + "b-1.jpg"} {
			if !l.Add(ex.Extract(get(p)), src) {
				t.Fatal("nothing learned")
			}
		}
		if i < n && !l.Add(ex.Extract(get(photos+oddName)), src) {
			t.Fatal("exact file not learned")
		}
	}
	kept := make([]*Model, 0, len(l.per))
	for _, m := range l.per {
		kept = append(kept, m)
	}
	return Corroborate(kept, 1)
}

// PMT-40: the exact file is known from three sources on, even with k = 1, and opens nothing else: another name with
// the same characters, a longer one, and the same name elsewhere stay refused (BK-PM50, ST-1423).
func TestExactFileLearned(t *testing.T) {
	odd := ex.Extract(get(photos + oddName))
	if m := exactLearner(t, 2); m.HasExact() || !strings.Contains(codes(m.Judge(odd)), ReasonClass) || m.KnowsExact(odd) {
		t.Error("two sources were enough")
	}
	insist := NewSourceLearner()
	for range 1000 {
		insist.Add(odd, "198.51.100.1")
	}
	if Corroborate([]*Model{insist.per["198.51.100.1"]}, 1).HasExact() {
		t.Error("one source that insists was enough")
	}
	m := exactLearner(t, 3)
	if got := codes(m.Judge(odd)); got != "" || !m.KnowsExact(odd) {
		t.Fatalf("learned file refused: %q", got)
	}
	if m.Learned != 10 {
		t.Errorf("exact files count as learned requests: %d", m.Learned)
	}
	for _, c := range []string{ClassMark, "p:$", "p:[", "p:]", "p:("} {
		if m.Sites["app.example"].Routes[odd.Route].Names["@p4"].Classes[c] {
			t.Errorf("class %q opened", c)
		}
	}
	for _, p := range []string{
		photos + strings.Replace(oddName, "543.jpg", "544.jpg", 1),
		photos + strings.Replace(oddName, "item", "ITEM", 1),
		photos + strings.ReplaceAll(oddName, "$", "%24"),
		photos + strings.ReplaceAll(oddName, "%", "%25"),
		photos + strings.ReplaceAll(oddName, "%CC", "%cc"),
		"/assets/public/images/other/" + oddName,
		photos + "a%CC%B2.jpg",
		photos + oddName + "?v=1",
	} {
		s := ex.Extract(get(p))
		if codes(m.Judge(s)) == "" || m.KnowsExact(s) {
			t.Errorf("%s: known", p)
		}
	}
	r := get(photos + oddName)
	r.Site = "other.example"
	if m.KnowsExact(ex.Extract(r)) {
		t.Error("known on another site")
	}
	r = get(photos + oddName)
	r.Headers = [][2]string{{"x-new", "1"}}
	if s := ex.Extract(r); m.KnowsExact(s) || codes(m.Judge(s)) != ReasonHeader {
		t.Error("an unknown header went with the file")
	}
	// A learned parameter with an empty name is judged as any other.
	if got := codes(learned(get("/a?=1")).Judge(ex.Extract(get("/a?=%3C")))); got != ReasonClass {
		t.Errorf("empty name: %q", got)
	}
}

// PMT-40: the model file and the log line keep the exact file; a line whose hash is malformed teaches nothing, since
// as an ordinary one it would open the characters of the name; a source with only exact files is not a source.
func TestExactFileRoundTrip(t *testing.T) {
	odd := ex.Extract(get(photos + oddName))
	raw, err := exactLearner(t, 3).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(raw)
	if err != nil || !m.KnowsExact(odd) {
		t.Fatalf("model round trip: %v", err)
	}
	plain, err := exactLearner(t, 0).Marshal()
	if err != nil || strings.Contains(string(plain), `"exact"`) {
		t.Errorf("a model with no exact file changed its bytes: %v", err)
	}
	line, ok := ShapeLine("r1", odd)
	if !ok || strings.Contains(line, "item!") {
		t.Fatalf("line: %v %s", ok, line)
	}
	if _, back, ok := ParseShapeLine(line); !ok || back.Exact != odd.Exact {
		t.Errorf("line round trip: %v %+v", ok, back)
	}
	if _, _, ok := ParseShapeLine(strings.Replace(line, odd.Exact, "zz", 1)); ok {
		t.Error("malformed hash accepted")
	}
	pol := DefaultPolicy()
	pol.MinLearnedRequests, pol.MinLearnedSources = 1000, 10
	l := NewSourceLearner()
	for i := range 1000 {
		l.Add(ex.Extract(get(photos+"a.jpg")), fmt.Sprintf("s%d", i%100%9))
	}
	for i := range 20 {
		l.Add(odd, fmt.Sprintf("only-exact-%d", i))
	}
	if _, err := l.Finish(pol, nil); err == nil || !strings.Contains(err.Error(), "from 9 sources") {
		t.Errorf("sources that showed only exact files count for the floor: %v", err)
	}
}

// PMT-40: three origins are three IPv4 addresses or three IPv6 /64, never three addresses of one /64, and what is not an
// address is no origin. The other floors count the sources as before (BK-PM50, ST-1423).
func TestExactFileOrigins(t *testing.T) {
	pol := DefaultPolicy()
	pol.MinLearnedRequests, pol.MinLearnedSources = 1000, 10
	odd, plain := ex.Extract(get(photos+oddName)), ex.Extract(get(photos+"a.jpg"))
	for name, c := range map[string]struct {
		device  bool
		sources []string
		known   bool
	}{
		"two of one /64":         {false, []string{"2001:db8::1", "2001:db8::2"}, false},
		"three of one /64":       {false, []string{"2001:db8::1", "2001:db8::2", "2001:db8::ffff:0:0:3"}, false},
		"three /64":              {false, []string{"2001:db8:0:1::1", "2001:db8:0:2::1", "2001:db8:0:3::1"}, true},
		"two /64":                {false, []string{"2001:db8:0:1::1", "2001:db8:0:1::2", "2001:db8:0:2::1"}, false},
		"three IPv4":             {false, []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}, true},
		"three mapped IPv4":      {false, []string{"::ffff:198.51.100.1", "::ffff:198.51.100.2", "::ffff:198.51.100.3"}, true},
		"mapped and plain":       {false, []string{"::ffff:198.51.100.1", "198.51.100.1", "198.51.100.2"}, false},
		"not addresses":          {false, []string{"unknown", "198.51.100.1:443", "[2001:db8::1]"}, false},
		"two and not an address": {false, []string{"198.51.100.1", "198.51.100.2", "unknown"}, false},
		"devices":                {true, []string{"d1", "d2", "d3"}, true},
	} {
		l := NewSourceLearner()
		if !c.device {
			l.ExactOrigin = AddressOrigin
		}
		for i := range 1000 {
			l.Add(plain, fmt.Sprintf("192.0.2.%d", i%50))
		}
		for _, src := range c.sources {
			l.Add(plain, src)
			l.Add(odd, src)
		}
		m, err := l.Finish(pol, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m.HasExact() != c.known || m.KnowsExact(odd) != c.known {
			t.Errorf("%s: known %v, want %v", name, m.HasExact(), c.known)
		}
		if m.Sources != 50+len(c.sources) || len(m.Judge(plain)) != 0 {
			t.Errorf("%s: the ordinary learning changed: %d sources", name, m.Sources)
		}
	}
}

// PMT-40: the plain learner does not count sources per item, so it never learns an exact file, nor the characters of its
// name, however many sources show it (BK-PM50, ST-1423).
func TestExactFileLearnedPlain(t *testing.T) {
	pol := DefaultPolicy()
	pol.MinLearnedRequests, pol.MinLearnedSources = 1000, 10
	odd := ex.Extract(get(photos + oddName))
	l := NewLearner()
	for i := range 1000 {
		if !l.Add(ex.Extract(get(fmt.Sprintf("%sa-%d.jpg", photos, i))), fmt.Sprintf("192.0.2.%d", i%50)) {
			t.Fatal("nothing learned")
		}
	}
	for i := range 5 {
		if l.Add(odd, fmt.Sprintf("192.0.2.%d", i)) {
			t.Error("the plain learner says it learned an exact file")
		}
	}
	m, err := l.Finish(pol)
	if err != nil {
		t.Fatal(err)
	}
	if m.HasExact() || m.KnowsExact(odd) || !strings.Contains(codes(m.Judge(odd)), ReasonClass) || m.Learned != 1000 {
		t.Errorf("exact file learned without counting sources: %d requests, %q", m.Learned, codes(m.Judge(odd)))
	}
}
