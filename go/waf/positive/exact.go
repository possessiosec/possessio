// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Exact file names (BK-PM50). A legitimate file can have a name that looks like a PHP call by variable name, such as
// `x$` + combining marks + `(...)` + `.jpg`: CRS rule 933180 reads any byte above 0x7f as part of a variable name, so
// the request is flagged, never teaches (BK-PM4), and the model does not know its characters either. Such a file is
// learned by its whole path, as a keyed hash, and teaches no character class: only that path is known afterwards.

// RuleVariableCall is the only CRS rule a request for such a file may have matched to teach it (BK-PM50), and the
// only one the WAF stops applying to the path of a file learned this way (BK-WAF74).
const RuleVariableCall = 933180

// minExactSources is how many sources must have shown an exact file, whatever -item-sources says.
const minExactSources = 3

// maxExact bounds the exact files one source teaches in one route.
const maxExact = 256

// passiveExt are the types a server only sends and a browser does not run: no script, no markup (SVG included), no
// document, no archive.
var passiveExt = map[string]bool{}

func init() {
	for _, e := range strings.Fields(`png jpg jpeg jfif gif webp avif ico bmp tif tiff heic
	woff woff2 ttf otf eot mp3 mp4 m4a m4v webm ogg oga ogv wav mov avi`) {
		passiveExt[e] = true
	}
}

// exactFile returns the keyed hash of the path when the request can be learned as an exact file: a GET or HEAD with no
// query, fragment or body, of a passive type, whose name has a `$` and whose every `$` is inert. Otherwise it is empty
// and the request is an ordinary one.
// The hash is of the path as the application receives it, not of the decoded one: another encoding of the same name is
// another file. A segment that is empty, `.` or `..`, or that still has a separator, a `%` or a control byte once
// decoded, is never exact: the application could read it in a second way.
func (e Extractor) exactFile(r Request, segs []string) string {
	if r.Method != "GET" && r.Method != "HEAD" || strings.ContainsAny(r.Path, "?#") || len(r.Body) > 0 || len(segs) < 2 {
		return ""
	}
	name := segs[len(segs)-1]
	if !passiveExt[extension(name)] || !strings.Contains(name, "$") {
		return ""
	}
	for _, s := range segs {
		if s == "" || s == "." || s == ".." || strings.ContainsFunc(s, ambiguous) || !utf8.ValidString(s) || !inertDollar(s) {
			return ""
		}
	}
	return e.hash("file " + r.Path)
}

func ambiguous(r rune) bool {
	return r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == '%' || r == ';'
}

// inertDollar says whether every run of `$` in s is followed by a name with no ASCII character in it. `$x(`, `$_GET`,
// `${...}` and `$ {...}` are not inert, and a `$` with nothing after it is not either.
func inertDollar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		for i < len(s) && s[i] == '$' {
			i++
		}
		if i == len(s) || s[i] < 0x80 {
			return false
		}
		for ; i < len(s) && nameByte(s[i]); i++ {
			if s[i] < 0x80 {
				return false
			}
		}
		i-- // the loop moves on; the byte that ended the name can be another `$`
	}
	return true
}

// nameByte says whether c is part of a PHP variable name as rule 933180 reads it.
func nameByte(c byte) bool {
	return c >= 0x7f || c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// learnExact records the exact file and nothing else: no class, length, header or count of the request.
func (m *Model) learnExact(s Shape) bool {
	site := m.Sites[s.Site]
	if site == nil {
		site = &Site{Headers: map[string]bool{}, Routes: map[string]*Route{}}
		m.Sites[s.Site] = site
	}
	r := site.Routes[s.Route]
	if r == nil {
		r = newRoute()
		site.Routes[s.Route] = r
	}
	if !r.Exact[s.Exact] && len(r.Exact) >= maxExact {
		return false
	}
	r.Exact[s.Exact] = true
	return true
}

// AddressOrigin is the origin of a source that is an address: an IPv6 address counts as its /64, which one client has
// whole, and an IPv4 one, also mapped in IPv6, as itself. What is not an address has none.
func AddressOrigin(source string) string {
	a, err := netip.ParseAddr(source)
	if err != nil {
		return ""
	}
	if a = a.Unmap().WithZone(""); a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ""
	}
	return p.String()
}

// keepExact drops from m the exact files that fewer than need distinct origins showed. origins[i] is the origin of
// per[i]; an empty one does not count.
func (m *Model) keepExact(per []*Model, origins []string, need int) {
	for sn, site := range m.Sites {
		for rn, r := range site.Routes {
			for h := range r.Exact {
				seen := map[string]bool{}
				for i, pm := range per {
					s := pm.Sites[sn]
					if origins[i] == "" || s == nil || s.Routes[rn] == nil || !s.Routes[rn].Exact[h] {
						continue
					}
					seen[origins[i]] = true
				}
				if len(seen) < need {
					delete(r.Exact, h)
				}
			}
		}
	}
}

// HasExact says whether the model learned any exact file.
func (m *Model) HasExact() bool {
	for _, s := range m.Sites {
		for _, r := range s.Routes {
			if len(r.Exact) > 0 {
				return true
			}
		}
	}
	return false
}

// KnowsExact says whether the shape is an exact file the model learned and the model would let the whole request
// pass: a known file with an unknown header, for example, is not.
func (m *Model) KnowsExact(s Shape) bool {
	if s.Exact == "" {
		return false
	}
	site := m.Sites[s.Site]
	if site == nil || site.Routes[s.Route] == nil || !site.Routes[s.Route].Exact[s.Exact] {
		return false
	}
	return len(m.Judge(s)) == 0
}

// exactName is the parameter name of the last path segment when the shape is an exact file of the route, or "".
func (r *Route) exactName(s Shape) string {
	if s.Exact == "" || !r.Exact[s.Exact] {
		return ""
	}
	f := strings.SplitN(s.Route, " ", 3)
	if len(f) != 3 {
		return ""
	}
	n, err := strconv.Atoi(f[1])
	if err != nil || n < 2 {
		return ""
	}
	return "@p" + strconv.Itoa(n-1)
}
