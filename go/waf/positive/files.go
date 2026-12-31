// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Files of a static directory (BK-PM36..PM38). The route key has only the first path segment, so before this every
// file under /assets/ was one route: a file type nobody ever published there (a backup, a 3D model, a state file)
// was as known as the images. A shape now says which directory a file is in and which type it has, both as keyed
// hashes, and the model learns which types each directory serves.

// staticExt are the extensions that make a file a static one. An extension outside the list (a name with a dot, a
// version, an e-mail domain) says nothing, and its directory is not judged.
var staticExt = map[string]bool{}

func init() {
	for _, e := range strings.Fields(`css js mjs cjs map json xml txt md html htm webmanifest wasm
	png jpg jpeg jfif gif svg webp avif ico bmp tif tiff heic
	woff woff2 ttf otf eot mp3 mp4 m4a m4v webm ogg oga ogv wav mov avi vtt srt m3u8 ts
	pdf csv doc docx xls xlsx ppt pptx odt ods odp rtf epub zip gz tar tgz bz2 xz 7z rar
	stl obj gltf glb apk ipa dmg exe msi deb rpm iso bin
	php asp aspx jsp do cgi`) {
		staticExt[e] = true
	}
}

// indexExt marks a path that ends in "/": the directory itself, whose listing or index is one more thing it serves.
const indexExt = "/"

// maxDirs bounds the directories one route records; the ones past it are judged as never seen.
const maxDirs = 1024

// file fills the shape's directory and file type from the decoded path segments. Only a read (GET, HEAD) of a path
// with a directory below the route's first segment, or in it, has them.
func (e Extractor) file(s *Shape, method string, segs []string) {
	s.Files = true
	if method != "GET" && method != "HEAD" || len(segs) < 2 {
		return
	}
	dir := make([]string, len(segs)-1)
	for i, d := range segs[:len(segs)-1] {
		if looksLikeID(d) {
			d = "{id}" // one directory per user or order is one directory, as in the route (fix B)
		}
		dir[i] = d
	}
	ext := extension(segs[len(segs)-1])
	s.Dir = e.hash(fmt.Sprintf("dir %q", dir))
	s.Ext = e.hash(fmt.Sprintf("ext %q", ext))
	s.Static = ext == indexExt || staticExt[ext]
}

var fileHash = regexp.MustCompile(`^[0-9a-f]{16}$`)

// filesWhole says whether a logged shape has the file fields as this version writes them: both hashes on a read with
// a directory, and nothing on any other request. A line of another version, or one whose fields do not agree with its
// own route, teaches no file and does not count towards judging them (BK-PM38).
func (s Shape) filesWhole() bool {
	if !s.Files {
		return s.Dir == "" && s.Ext == "" && !s.Static
	}
	f := strings.SplitN(s.Route, " ", 3)
	if len(f) != 3 {
		return false
	}
	n, err := strconv.Atoi(f[1])
	if err != nil {
		return false
	}
	if (f[0] == "GET" || f[0] == "HEAD") && n >= 2 {
		return fileHash.MatchString(s.Dir) && fileHash.MatchString(s.Ext)
	}
	return s.Dir == "" && s.Ext == "" && !s.Static
}

// enoughFiles says whether the requests that had the file fields, by source, are enough by themselves: the same
// volume, sources and share per source that the whole model needs (BK-PM5, BK-PM38).
func (p Policy) enoughFiles(perSource []int) bool {
	n, sources, top := 0, 0, 0
	for _, k := range perSource {
		if k > 0 {
			n, sources, top = n+k, sources+1, max(top, k)
		}
	}
	return n >= p.MinLearnedRequests && sources >= p.MinLearnedSources && float64(top) <= p.MaxLearnedShare*float64(n)
}

// FilesPending says what a model still has to learn before its files are judged, or "" when they are (BK-PM38).
func (m *Model) FilesPending(p Policy) string {
	if m.FileTypes {
		return ""
	}
	return fmt.Sprintf("file types from %d of %d requests and %d of %d sources, none above %g%%",
		m.FilesLearned, p.MinLearnedRequests, m.FilesSources, p.MinLearnedSources, 100*p.MaxLearnedShare)
}

// extension of a decoded file name: what follows its last dot, in lowercase; empty without one. A name with "@" is
// an address, not a file.
func extension(name string) string {
	if name == "" {
		return indexExt
	}
	i := strings.LastIndexByte(name, '.')
	if i < 0 || strings.Contains(name, "@") {
		return ""
	}
	return strings.ToLower(name[i+1:])
}

// learnFile records what the shape's directory serves.
func (r *Route) learnFile(s Shape) {
	if s.Dir == "" {
		return
	}
	if !s.Static {
		if len(r.Loose) < maxDirs {
			r.Loose[s.Dir] = true
		}
		return
	}
	r.Exts[s.Ext] = true
	d := r.Files[s.Dir]
	if d == nil {
		if len(r.Files) >= maxDirs {
			return
		}
		d = map[string]bool{}
		r.Files[s.Dir] = d
	}
	d[s.Ext] = true
}

// knownFile judges the shape's file. In a directory that served only static files, a type it never served is
// unknown. In a directory never seen, the type has to be one the route served, and only when the whole route is
// static. A directory that also answers names that are not files is a resource of the application: not judged here.
func (r *Route) knownFile(s Shape) bool {
	if s.Dir == "" || r.Loose[s.Dir] {
		return true
	}
	if d := r.Files[s.Dir]; d != nil {
		return d[s.Ext]
	}
	return len(r.Files) == 0 || len(r.Loose) > 0 || r.Exts[s.Ext]
}

// corroborateFiles merges what the sources saw: a file type of a directory, a type of the route and a directory with
// other names each need k sources, as any item of the model (BK-PM20).
func corroborateFiles(r *Route, rs []*Route, k int) {
	var exts, loose []map[string]bool
	files := map[string][]map[string]bool{}
	for _, x := range rs {
		exts, loose = append(exts, x.Exts), append(loose, x.Loose)
		for d, es := range x.Files {
			files[d] = append(files[d], es)
		}
	}
	r.Exts, r.Loose, r.Files = atLeast(exts, k), atLeast(loose, k), map[string]map[string]bool{}
	for d, es := range files {
		if in := atLeast(es, k); len(in) > 0 {
			r.Files[d] = in
		}
	}
}
