// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Format names the model file and the design it implements: the fourth measurement of the lab (fixes A to D).
// A model file of another format is refused.
const Format = "possessio-positive-model/4"

// commonPunct: in free text, these ASCII punctuation marks are one class, always accepted (fix C). The rest of
// ASCII punctuation ($ { } < > ; | ` \ [ ] ^ ~ = * %) is syntax and keeps a class of its own.
const commonPunct = "-.,!?:()/_@&+'\"#"

// freeLetters: in free text every letter and combining mark is one class, always accepted (fix D).
var freeLetters = map[string]bool{ClassLower: true, ClassUpper: true, ClassLetter: true, ClassMark: true}

// Name is what the model learned about one parameter name of a route.
type Name struct {
	N        int             `json:"n"`
	Types    map[string]bool `json:"types"`
	Classes  map[string]bool `json:"classes"`
	MaxLen   int             `json:"max_len"`
	Distinct map[string]int  `json:"distinct"` // value hash -> times seen, up to 9 hashes
	Ints     bool            `json:"ints"`     // every value seen is an integer
	Repeated bool            `json:"repeated"`
}

// free: the name was seen with a letter and a space, so it holds free text (fixes C and D).
func (n *Name) free() bool {
	return n.Classes[ClassSpace] && (n.Classes[ClassLower] || n.Classes[ClassUpper] || n.Classes[ClassLetter])
}

// enumeration: at least 50 values, at most 8 distinct, each seen at least 5 times, and never when every value is
// an integer (then class and length apply). Fix A.
func (n *Name) enumeration() bool {
	if n.N < 50 || len(n.Distinct) > 8 || n.Ints {
		return false
	}
	for _, k := range n.Distinct {
		if k < 5 {
			return false
		}
	}
	return true
}

// Route is what the model learned about one route of a site.
type Route struct {
	Media          map[string]bool  `json:"media"`
	Encodings      map[string]bool  `json:"encodings"`
	Chunked        bool             `json:"chunked"`
	Names          map[string]*Name `json:"names"`
	MaxFields      int              `json:"max_fields"`
	MaxParts       int              `json:"max_parts"`
	MaxPartHeaders int              `json:"max_part_headers"`
	MaxList        map[string]int   `json:"max_list"`
	// Files is what each static directory served (directory hash -> extension hashes), Exts every extension of the
	// route and Loose the directories that also answered names that are not files (BK-PM36).
	Files map[string]map[string]bool `json:"files,omitempty"`
	Exts  map[string]bool            `json:"exts,omitempty"`
	Loose map[string]bool            `json:"loose,omitempty"`
	// Exact are the files known by their exact path only (BK-PM50).
	Exact map[string]bool `json:"exact,omitempty"`
}

// Site is what the model learned about one site.
type Site struct {
	Headers map[string]bool   `json:"headers"` // non-standard headers seen
	Routes  map[string]*Route `json:"routes"`
}

// Model is the positive model of every site. Learning is not safe for concurrent use; a loaded model is read
// only and safe.
type Model struct {
	Format  string           `json:"format"`
	KeyID   string           `json:"key_id"`  // id of the key the hashes were made with (KeyID); empty: unknown
	Learned int              `json:"learned"` // requests learned
	Sources int              `json:"sources"` // distinct sources among them
	Sites   map[string]*Site `json:"sites"`
	// Provenance is set by the corroborated learner (BK-PM20..PM26); a model of the plain learner has none.
	Provenance *Provenance `json:"provenance,omitempty"`
	// FileTypes says enough was learned about files to judge them. Without it (a model from before BK-PM36, or one
	// whose log is still mostly from before it) the files are not judged, and serve raises an alarm (BK-PM38).
	// FilesLearned and FilesSources are the learned requests whose line had the file fields, and their sources.
	FileTypes    bool `json:"file_types,omitempty"`
	FilesLearned int  `json:"files_learned,omitempty"`
	FilesSources int  `json:"files_sources,omitempty"`
}

// keyIDLabel is the message keyed to name a key: the id says which key made the hashes, never the key.
const keyIDLabel = "possessio-positive-key"

// KeyID names a hash key without revealing it: HMAC-SHA-256 of a fixed label under the key, first 64 bits in hex.
// The model records it; a model judged with another key would find no learned hash, so it never blocks (BK-PM13).
func KeyID(key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(keyIDLabel)) // hash.Hash.Write never fails
	return hex.EncodeToString(m.Sum(nil)[:8])
}

// KeyMatches says whether the model was learned with key. A model without a key id (older files) never matches.
func (m *Model) KeyMatches(key []byte) bool {
	return m.KeyID != "" && hmac.Equal([]byte(m.KeyID), []byte(KeyID(key)))
}

func New() *Model { return &Model{Format: Format, Sites: map[string]*Site{}} }

func newRoute() *Route {
	return &Route{Media: map[string]bool{}, Encodings: map[string]bool{}, Names: map[string]*Name{}, MaxList: map[string]int{},
		Files: map[string]map[string]bool{}, Exts: map[string]bool{}, Loose: map[string]bool{}, Exact: map[string]bool{}}
}

// Learn adds one shape. A shape that does not decode or is above a limit teaches nothing (BK-PM6). An exact file
// teaches only itself and does not count as a learned request (BK-PM50).
func (m *Model) Learn(s Shape) bool {
	if s.Invalid != "" || s.Limit != "" {
		return false
	}
	if s.Exact != "" {
		return m.learnExact(s)
	}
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
	if s.Files {
		m.FilesLearned++
		r.learnFile(s)
	}
	m.FileTypes = m.FilesLearned == m.Learned+1 // every line had them; a learner with a policy decides by volume
	r.Media[s.Media] = true
	r.Encodings[s.Encoding] = true
	r.Chunked = r.Chunked || s.Chunked
	r.MaxFields = max(r.MaxFields, s.Fields)
	r.MaxParts = max(r.MaxParts, s.Parts)
	r.MaxPartHeaders = max(r.MaxPartHeaders, s.PartHeaders)
	for k, n := range s.Lists {
		r.MaxList[k] = max(r.MaxList[k], n)
	}
	for name, vs := range s.Values {
		n := r.Names[name]
		if n == nil {
			n = &Name{Types: map[string]bool{}, Classes: map[string]bool{}, Distinct: map[string]int{}, Ints: true}
			r.Names[name] = n
		}
		if len(vs) > 1 && !strings.HasSuffix(name, "[]") {
			n.Repeated = true
		}
		for _, v := range vs {
			n.N++
			n.Types[v.Type] = true
			for _, c := range v.Classes {
				n.Classes[c] = true
			}
			n.MaxLen = max(n.MaxLen, v.Len)
			if _, ok := n.Distinct[v.Hash]; ok || len(n.Distinct) <= 8 {
				n.Distinct[v.Hash]++
			}
			n.Ints = n.Ints && v.Int
		}
	}
	for _, h := range s.Headers {
		site.Headers[h] = true
	}
	m.Learned++
	return true
}

// Reason is why the model would refuse a request. Name is the parameter or header name, when there is one.
type Reason struct {
	Code string
	Name string
}

// Reason codes. They are stable: logs and readiness count them.
const (
	ReasonLimit       = "limit"          // above an inspection limit (BK-PM6)
	ReasonMalformed   = "malformed"      // does not decode
	ReasonHeader      = "unknown_header" // non-standard header never seen on the site
	ReasonRoute       = "unknown_route"  // site or route never seen
	ReasonFile        = "unknown_file"   // a file type its directory never served (BK-PM37)
	ReasonMedia       = "unknown_media"
	ReasonEncoding    = "unknown_encoding"
	ReasonChunked     = "chunked"
	ReasonFields      = "fields"
	ReasonParts       = "parts"
	ReasonPartHeaders = "part_headers"
	ReasonList        = "list"
	ReasonName        = "unknown_name"
	ReasonRepeated    = "repeated_name"
	ReasonType        = "type"
	ReasonEnumeration = "enumeration"
	ReasonLength      = "length"
	ReasonClass       = "class" // a character class never seen in the name
)

// Judge returns why the model would refuse the shape; empty means it passes. Unknown is refused.
func (m *Model) Judge(s Shape) []Reason {
	var out []Reason
	if s.Limit != "" {
		out = append(out, Reason{ReasonLimit, s.Limit})
	}
	if s.Invalid != "" {
		out = append(out, Reason{ReasonMalformed, s.Invalid})
	}
	site := m.Sites[s.Site]
	if site == nil {
		return append(out, Reason{Code: ReasonRoute})
	}
	for _, h := range s.Headers {
		if !site.Headers[h] {
			out = append(out, Reason{Code: ReasonHeader})
		}
	}
	r := site.Routes[s.Route]
	if r == nil {
		return append(out, Reason{Code: ReasonRoute})
	}
	if m.FileTypes && s.Files && !r.knownFile(s) {
		out = append(out, Reason{Code: ReasonFile})
	}
	if !r.Media[s.Media] {
		out = append(out, Reason{Code: ReasonMedia})
	}
	if !r.Encodings[s.Encoding] {
		out = append(out, Reason{Code: ReasonEncoding})
	}
	if s.Chunked && !r.Chunked {
		out = append(out, Reason{Code: ReasonChunked})
	}
	if s.Fields > 2*r.MaxFields && s.Fields > r.MaxFields {
		out = append(out, Reason{Code: ReasonFields})
	}
	if s.Parts > 2*r.MaxParts && s.Parts > r.MaxParts {
		out = append(out, Reason{Code: ReasonParts})
	}
	if s.PartHeaders > r.MaxPartHeaders {
		out = append(out, Reason{Code: ReasonPartHeaders})
	}
	for k, n := range s.Lists {
		if n > 2*r.MaxList[k] {
			out = append(out, Reason{ReasonList, known(r, k)})
		}
	}
	names := make([]string, 0, len(s.Values))
	for k := range s.Values {
		names = append(names, k)
	}
	sort.Strings(names)
	exact := r.exactName(s)
	for _, name := range names {
		vs := s.Values[name]
		n := r.Names[name]
		if n == nil {
			out = append(out, Reason{Code: ReasonName})
			continue
		}
		if len(vs) > 1 && !strings.HasSuffix(name, "[]") && !n.Repeated {
			out = append(out, Reason{ReasonRepeated, name})
		}
		if ok, covered := engineIOParam(s, name, vs); covered {
			if !ok {
				out = append(out, Reason{ReasonClass, name})
			}
			continue
		}
		if exact != "" && name == exact {
			continue // the whole path was learned: its characters, length and value are the learned ones
		}
		limit := max(2*n.MaxLen, 16)
		enum, free := n.enumeration(), n.free()
		for _, v := range vs {
			if !n.Types[v.Type] {
				out = append(out, Reason{ReasonType, name})
			}
			if _, ok := n.Distinct[v.Hash]; enum && !ok {
				out = append(out, Reason{ReasonEnumeration, name})
				continue
			}
			if v.Len > limit {
				out = append(out, Reason{ReasonLength, name})
			}
			for _, c := range v.Classes {
				if free && (freeLetters[c] || len(c) == 3 && strings.HasPrefix(c, "p:") && strings.ContainsRune(commonPunct, rune(c[2]))) {
					continue
				}
				if !n.Classes[c] {
					out = append(out, Reason{ReasonClass, name})
					break
				}
			}
		}
	}
	return out
}

// known returns the name only when the model learned it: a name the client invented is never logged.
func known(r *Route, name string) string {
	if _, ok := r.Names[name]; ok {
		return name
	}
	if _, ok := r.MaxList[name]; ok {
		return name
	}
	return ""
}

// Marshal writes the model file. Its bytes name the model: see Fingerprint.
func (m *Model) Marshal() ([]byte, error) {
	return json.Marshal(m)
}

// Fingerprint names a model file by its bytes; the readiness state records the fingerprint it observed.
func Fingerprint(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:8])
}

// Parse reads a model file with the strict parser and refuses another format or a malformed field.
func Parse(raw []byte) (*Model, error) {
	obj, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return nil, err
	}
	if f, _ := obj["format"].(string); f != Format {
		return nil, fmt.Errorf("positive: model format %q, want %q", f, Format)
	}
	m := New()
	if v, ok := obj["key_id"]; ok {
		if m.KeyID, ok = v.(string); !ok || !validKeyID(m.KeyID) {
			return nil, errBad("key_id")
		}
	}
	if v, ok := obj["file_types"]; ok {
		if m.FileTypes, ok = v.(bool); !ok {
			return nil, errBad("file_types")
		}
	}
	var c counts
	m.Learned = c.num("learned", obj["learned"])
	m.Sources = c.num("sources", obj["sources"])
	if v, ok := obj["files_learned"]; ok {
		m.FilesLearned = c.num("files_learned", v)
	}
	if v, ok := obj["files_sources"]; ok {
		m.FilesSources = c.num("files_sources", v)
	}
	if v, ok := obj["provenance"]; ok {
		po, ok := v.(map[string]any)
		if !ok {
			return nil, errBad("provenance")
		}
		p := &Provenance{Corroboration: c.num("corroboration", po["corroboration"])}
		if _, has := po["retracted"]; has {
			p.Retracted = c.num("retracted", po["retracted"])
		}
		p.AppVersion, _ = po["app_version"].(string)
		if p.Source, _ = po["source"].(string); p.Source != "" && p.Source != "address" && p.Source != "device" {
			return nil, errBad("provenance")
		}
		p.RetractionID, _ = po["retraction_id"].(string)
		if p.Corroboration < 1 || (p.AppVersion != "" && !ValidAppVersion(p.AppVersion)) || !validKeyID(p.RetractionID) || (p.Retracted > 0) != (p.RetractionID != "") {
			return nil, errBad("provenance")
		}
		m.Provenance = p
	}
	sites, ok := obj["sites"].(map[string]any)
	if !ok {
		return nil, errBad("sites")
	}
	for sk, sv := range sites {
		so, ok := sv.(map[string]any)
		if !ok {
			return nil, errBad("site")
		}
		site := &Site{Headers: bools(so["headers"]), Routes: map[string]*Route{}}
		routes, ok := so["routes"].(map[string]any)
		if !ok {
			return nil, errBad("routes")
		}
		for rk, rv := range routes {
			ro, ok := rv.(map[string]any)
			if !ok {
				return nil, errBad("route")
			}
			chunked, _ := ro["chunked"].(bool)
			r := &Route{Media: bools(ro["media"]), Encodings: bools(ro["encodings"]), Chunked: chunked,
				Names: map[string]*Name{}, MaxFields: c.num("max_fields", ro["max_fields"]),
				MaxParts: c.num("max_parts", ro["max_parts"]), MaxPartHeaders: c.num("max_part_headers", ro["max_part_headers"]),
				MaxList: c.ints("max_list", ro["max_list"]), Files: map[string]map[string]bool{},
				Exts: bools(ro["exts"]), Loose: bools(ro["loose"]), Exact: bools(ro["exact"])}
			if fv, has := ro["files"]; has {
				fo, ok := fv.(map[string]any)
				if !ok {
					return nil, errBad("files")
				}
				for d, es := range fo {
					r.Files[d] = bools(es)
				}
			}
			names, ok := ro["names"].(map[string]any)
			if !ok {
				return nil, errBad("names")
			}
			for nk, nv := range names {
				no, ok := nv.(map[string]any)
				if !ok {
					return nil, errBad("name")
				}
				i, _ := no["ints"].(bool)
				rep, _ := no["repeated"].(bool)
				r.Names[nk] = &Name{N: c.num("n", no["n"]), Types: bools(no["types"]), Classes: bools(no["classes"]),
					MaxLen: c.num("max_len", no["max_len"]), Distinct: c.ints("distinct", no["distinct"]), Ints: i, Repeated: rep}
			}
			site.Routes[rk] = r
		}
		m.Sites[sk] = site
	}
	if c.bad != "" {
		return nil, errBad(c.bad)
	}
	return m, nil
}

// validKeyID: a key id is empty (unknown) or 16 lowercase hex digits.
func validKeyID(s string) bool {
	if s == "" {
		return true
	}
	if len(s) != 16 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func errBad(what string) error { return errors.New("positive: model field " + what + " is malformed") }

// maxCount é o teto de uma contagem lida do JSON (2^31 − 1): a conversão para int nunca trunca, em nenhuma
// plataforma.
const maxCount = math.MaxInt32

// counts lê contagens do JSON estrito. Ausente, de outro tipo ou negativa vira 0, como sempre; acima de maxCount o
// documento é recusado (bad guarda o primeiro campo), em vez de truncar em silêncio numa plataforma de 32 bits.
type counts struct{ bad string }

func (c *counts) num(field string, v any) int {
	n, _ := v.(int64)
	if n < 0 {
		return 0
	}
	if n > maxCount {
		if c.bad == "" {
			c.bad = field
		}
		return 0
	}
	return int(n)
}

func (c *counts) ints(field string, v any) map[string]int {
	out := map[string]int{}
	o, _ := v.(map[string]any)
	for k, n := range o {
		out[k] = c.num(field, n)
	}
	return out
}

func bools(v any) map[string]bool {
	out := map[string]bool{}
	o, _ := v.(map[string]any)
	for k, b := range o {
		if t, _ := b.(bool); t {
			out[k] = true
		}
	}
	return out
}
