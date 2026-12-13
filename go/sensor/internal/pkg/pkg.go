// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package pkg writes deb, rpm, apk and tar.gz packages with the standard
// library only, so the release needs no third-party packaging tool
// (BK-N17). The output is deterministic: every timestamp is Spec.Time,
// every owner is root, entries are sorted.
package pkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Arch names one CPU in each package format.
type Arch struct {
	Go, Deb, RPM, APK string
}

var arches = map[string]Arch{
	"amd64": {"amd64", "amd64", "x86_64", "x86_64"},
	"386":   {"386", "i386", "i686", "x86"},
	"arm64": {"arm64", "arm64", "aarch64", "aarch64"},
	"armv7": {"armv7", "armhf", "armv7hl", "armv7"},
}

// ArchOf maps amd64, 386, arm64 or armv7 to the package names.
func ArchOf(goarch string) (Arch, error) {
	a, ok := arches[goarch]
	if !ok {
		return Arch{}, fmt.Errorf("pkg: unsupported architecture %q", goarch)
	}
	return a, nil
}

// File is one entry. Body is the content of a regular file.
type File struct {
	Dst    string
	Mode   int64
	Body   []byte
	Dir    bool
	Config bool
}

// Spec describes a package. It declares no dependency: the binaries are
// self-contained (BK-N16) and the scripts use only /bin/sh.
type Spec struct {
	Name, Version, Release, Arch string
	Summary, Description         string
	License, Maintainer, URL     string
	Time                         time.Time
	Files                        []File
	PostInstall, PreRemove       string
}

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)
	verRe  = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~]*$`)
	relRe  = regexp.MustCompile(`^[0-9][A-Za-z0-9.]*$`)
)

func (s Spec) check() (Arch, error) {
	a, err := ArchOf(s.Arch)
	if err != nil {
		return a, err
	}
	if !nameRe.MatchString(s.Name) || !verRe.MatchString(s.Version) || !relRe.MatchString(s.Release) {
		return a, errors.New("pkg: bad name, version or release")
	}
	seen := map[string]bool{}
	for _, f := range s.Files {
		if !strings.HasPrefix(f.Dst, "/") || path.Clean(f.Dst) != f.Dst || f.Dst == "/" || strings.ContainsAny(f.Dst, " \n\t\\") {
			return a, fmt.Errorf("pkg: bad destination %q", f.Dst)
		}
		if seen[f.Dst] {
			return a, fmt.Errorf("pkg: duplicate %q", f.Dst)
		}
		seen[f.Dst] = true
	}
	return a, nil
}

// entries returns the files sorted, with every parent directory that the
// package does not list added (mode 0755) for formats that need them.
func (s Spec) entries(parents bool) []File {
	have := map[string]File{}
	for _, f := range s.Files {
		have[f.Dst] = f
	}
	if parents {
		for _, f := range s.Files {
			for d := path.Dir(f.Dst); d != "/"; d = path.Dir(d) {
				if _, ok := have[d]; !ok {
					have[d] = File{Dst: d, Mode: 0o755, Dir: true}
				}
			}
		}
	}
	out := make([]File, 0, len(have))
	for _, f := range have {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dst < out[j].Dst })
	return out
}

func (s Spec) size() int64 {
	var n int64
	for _, f := range s.Files {
		n += int64(len(f.Body))
	}
	return n
}

// tarball writes entries into a tar stream and keeps the first error, so
// that a long list of entries is checked once, at finish.
type tarball struct {
	tw     *tar.Writer
	mtime  time.Time
	format tar.Format
	err    error
}

func newTar(w io.Writer, t time.Time, f tar.Format) *tarball {
	return &tarball{tw: tar.NewWriter(w), mtime: t.UTC(), format: f}
}

func (t *tarball) dir(name string, mode int64) {
	if t.err == nil {
		t.err = t.tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: mode, ModTime: t.mtime,
			Uname: "root", Gname: "root", Format: t.format})
	}
}

func (t *tarball) file(name string, mode int64, body []byte, pax map[string]string) {
	if t.err != nil {
		return
	}
	h := &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: int64(len(body)), ModTime: t.mtime,
		Uname: "root", Gname: "root", Format: t.format, PAXRecords: pax}
	if t.err = t.tw.WriteHeader(h); t.err == nil {
		_, t.err = t.tw.Write(body)
	}
}

// finish closes the archive (or only flushes it, for apk's cut control
// segment) and returns the first error.
func (t *tarball) finish(cut bool) error {
	if t.err != nil {
		return t.err
	}
	if cut {
		return t.tw.Flush()
	}
	return t.tw.Close()
}

func gz(w io.Writer, t time.Time) *gzip.Writer {
	z, _ := gzip.NewWriterLevel(w, gzip.BestCompression) // the level is a valid constant
	z.ModTime = t.UTC()
	z.OS = 3 // Unix, fixed
	return z
}

func gzBytes(b []byte, t time.Time) ([]byte, error) {
	var out bytes.Buffer
	z := gz(&out, t)
	if _, err := z.Write(b); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Tar writes a tar.gz to unpack at /, with the install scripts under
// /usr/share/<name>/ for the operator to run.
func Tar(w io.Writer, s Spec) error {
	if _, err := s.check(); err != nil {
		return err
	}
	if s.PostInstall != "" {
		s.Files = append(s.Files, File{Dst: "/usr/share/" + s.Name + "/postinstall.sh", Mode: 0o755, Body: []byte(s.PostInstall)})
	}
	if s.PreRemove != "" {
		s.Files = append(s.Files, File{Dst: "/usr/share/" + s.Name + "/preremove.sh", Mode: 0o755, Body: []byte(s.PreRemove)})
	}
	z := gz(w, s.Time)
	tb := newTar(z, s.Time, tar.FormatUSTAR)
	for _, f := range s.entries(true) {
		name := strings.TrimPrefix(f.Dst, "/")
		if f.Dir {
			tb.dir(name+"/", f.Mode)
		} else {
			tb.file(name, f.Mode, f.Body, nil)
		}
	}
	if err := tb.finish(false); err != nil {
		return err
	}
	return z.Close()
}
