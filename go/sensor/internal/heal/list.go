// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package heal is the core of possessio-heal (host-containment.md §5 and §6,
// BK-N220..N243): a good list of the declared web roots, kept before any
// attack and changed only by a release notice; "freeze now", which moves to
// quarantine what is not in the list and restores what changed; and thaw,
// which needs two signatures. It writes only inside the declared roots and
// its quarantine, never follows a symbolic link and never runs what it
// restores or quarantines.
package heal

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
	"sort"
	"strconv"
	"strings"

	"possessio/sensor/internal/fim"
	"possessio/sensor/internal/strictjson"
)

// Limits of a good list.
const (
	MaxListBytes   = 32 << 20
	MaxEntries     = 200000
	MaxPathLen     = 4096
	MaxCopyBytes   = fim.DefaultMaxFileSize // BK-N224: larger files are checked by hash only
	maxRootsInList = 16
)

// Entry is one path of the good list: the sensor's baseline entry (BK-N220).
// Secret marks a file the operator excluded from the good copy (BK-N224).
type Entry struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	SHA256 string `json:"sha256,omitempty"`
	Target string `json:"target,omitempty"`
	Secret bool   `json:"secret,omitempty"`
}

// RootList is the good list of one declared web root.
type RootList struct {
	Root    string  `json:"root"`
	Entries []Entry `json:"entries"`
}

// List is what a release notice installs (BK-N222).
type List struct {
	V      int        `json:"v"`
	Roots  []RootList `json:"roots"`
	Source string     `json:"source"` // pipeline | operator
}

// ParseList decodes a list strictly and checks every entry.
func ParseList(b []byte) (List, error) {
	var l List
	if len(b) > MaxListBytes {
		return l, errors.New("heal: list too large")
	}
	if err := strictjson.Decode(b, &l); err != nil {
		return l, errors.New("heal: list: " + err.Error())
	}
	if l.V != 1 || (l.Source != "pipeline" && l.Source != "operator") || len(l.Roots) == 0 || len(l.Roots) > maxRootsInList {
		return l, errors.New("heal: list: version, source or roots")
	}
	n := 0
	seenRoot := map[string]bool{}
	for i := range l.Roots {
		r := &l.Roots[i]
		if !cleanAbs(r.Root) || seenRoot[r.Root] {
			return l, errors.New("heal: list: root must be a clean absolute path, once")
		}
		seenRoot[r.Root] = true
		seen := map[string]bool{}
		for _, e := range r.Entries {
			n++
			if n > MaxEntries {
				return l, errors.New("heal: list: too many entries")
			}
			if err := checkEntry(e); err != nil {
				return l, err
			}
			if seen[e.Path] {
				return l, errors.New("heal: list: duplicate path " + strconv.Quote(e.Path))
			}
			seen[e.Path] = true
		}
		// Every listed path's parents must be listed directories, so a
		// restore never has to invent a directory.
		for _, e := range r.Entries {
			for d := path.Dir(e.Path); d != "."; d = path.Dir(d) {
				if !seen[d] {
					return l, errors.New("heal: list: parent of " + strconv.Quote(e.Path) + " is not listed")
				}
			}
		}
		sort.Slice(r.Entries, func(i, j int) bool { return r.Entries[i].Path < r.Entries[j].Path })
		for _, e := range r.Entries {
			for d := path.Dir(e.Path); d != "."; d = path.Dir(d) {
				if p := find(r.Entries, d); p == nil || p.Type != fim.TypeDir {
					return l, errors.New("heal: list: parent of " + strconv.Quote(e.Path) + " is not a directory")
				}
			}
		}
	}
	return l, nil
}

func find(es []Entry, p string) *Entry {
	i := sort.Search(len(es), func(i int) bool { return es[i].Path >= p })
	if i < len(es) && es[i].Path == p {
		return &es[i]
	}
	return nil
}

func cleanAbs(p string) bool {
	return strings.HasPrefix(p, "/") && path.Clean(p) == p && len(p) <= MaxPathLen && !strings.ContainsAny(p, "\x00\n\r")
}

// CleanRel reports whether p is a clean, relative, slash-separated path
// inside a root: no "..", no ".", no leading slash, no NUL or newline.
func CleanRel(p string) bool {
	if p == "" || p == "." || len(p) > MaxPathLen || strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, "\x00\n\r\\") {
		return false
	}
	for _, c := range strings.Split(p, "/") {
		if c == ".." || c == "." || c == "" {
			return false
		}
	}
	return true
}

func checkEntry(e Entry) error {
	bad := func(why string) error { return errors.New("heal: list: " + strconv.Quote(e.Path) + ": " + why) }
	if !CleanRel(e.Path) {
		return bad("path")
	}
	if e.Mode&^0o7777 != 0 || e.UID < 0 || e.GID < 0 || e.Size < 0 {
		return bad("mode, owner or size")
	}
	switch e.Type {
	case fim.TypeFile:
		if b, err := hex.DecodeString(e.SHA256); err != nil || len(b) != 32 || e.Target != "" {
			return bad("a file needs its sha256")
		}
	case fim.TypeDir:
		if e.SHA256 != "" || e.Target != "" || e.Secret {
			return bad("a directory has no content")
		}
	case fim.TypeSymlink:
		if e.Target == "" || len(e.Target) > MaxPathLen || strings.ContainsAny(e.Target, "\x00\n\r") || e.SHA256 != "" {
			return bad("a link needs its target")
		}
	default:
		return bad("type")
	}
	return nil
}

// Hash is the identity of a list: the SHA-256 of its exact bytes, which is
// what a release notice signs.
func Hash(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// FromScan turns a sensor scan into list entries (the manifest a pipeline or
// an operator signs). Unreadable entries make it fail: a list must be whole.
func FromScan(res fim.Result, secret func(string) bool) ([]Entry, error) {
	out := make([]Entry, 0, len(res.Entries))
	for _, e := range res.Entries {
		if e.Skipped == fim.SkippedUnreadable || e.Type == fim.TypeOther || (e.Type == fim.TypeFile && e.SHA256 == "" && e.Skipped != fim.SkippedTooLarge) {
			return nil, errors.New("heal: manifest: " + e.Path + " could not be read")
		}
		if e.Type == fim.TypeFile && e.Skipped == fim.SkippedTooLarge {
			return nil, errors.New("heal: manifest: " + e.Path + " is above the size limit; raise it or exclude the file")
		}
		out = append(out, Entry{Path: e.Path, Type: e.Type, Size: e.Size, Mode: e.Mode, UID: e.UID, GID: e.GID,
			SHA256: e.SHA256, Target: e.Target, Secret: secret != nil && secret(e.Path)})
	}
	return out, nil
}
