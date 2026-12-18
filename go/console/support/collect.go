// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Kind says how a source is read and redacted.
type Kind string

// Kinds of source.
const (
	KindLog  Kind = "log"  // lines, newest kept, filtered by period, redacted line by line
	KindJSON Kind = "json" // one JSON document (configuration, status), redacted field by field
	KindEnv  Kind = "env"  // KEY=VALUE file, secret values dropped
	KindDir  Kind = "dir"  // a folder of log files (the host's container spool, the console trail)
)

// Roles the summary reads.
const (
	RoleGate      = "gate"      // the gate's chained decision log
	RoleWAF       = "waf"       // possessio-waf log
	RoleEdge      = "edge"      // the edge's refusal log (Envoy 403/413 lines)
	RoleContainer = "container" // container output spooled on the host
	RoleApp       = "app"       // the protected application's own logs
	RoleSensor    = "sensor"    // the collector's JSONL (servers' sensors)
	RoleAudit     = "audit"     // audit trails
	RoleConfig    = "config"    // configuration in force
)

// Source is one file or folder that goes into the package.
type Source struct {
	Name    string // path inside the zip, e.g. logs/gate-decisoes.log; for KindDir the folder
	Path    string
	Kind    Kind
	Role    string
	Rotated bool   // also read Path.1 (the older half after a rotation)
	About   string // one line for the reader: what this is and what to look for
}

// File is what the package says about one entry it holds or wanted to hold.
type File struct {
	Name      string `json:"name"`
	Source    string `json:"source"`
	Role      string `json:"role"`
	About     string `json:"about,omitempty"`
	Bytes     int    `json:"bytes"`
	Lines     int    `json:"lines,omitempty"`
	Dropped   int    `json:"lines_before_period,omitempty"`
	Truncated bool   `json:"cut_at_size_limit,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Missing   string `json:"missing,omitempty"` // why it is not in the package
}

var (
	leadRFC3339 = regexp.MustCompile(`^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s`)
	leadGoLog   = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s`)
	timeKeys    = []string{"ts", "at", "time", "timestamp", "@timestamp", "received_at"}
)

// lineTime finds when a line was written; false when it says nothing.
func lineTime(line string) (time.Time, bool) {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(t), &m) == nil {
			for _, k := range timeKeys {
				if s, ok := m[k].(string); ok {
					if at, ok := parseTime(s); ok {
						return at, true
					}
				}
			}
		}
		return time.Time{}, false
	}
	if g := leadRFC3339.FindStringSubmatch(t); g != nil {
		return parseTime(g[1])
	}
	if g := leadGoLog.FindStringSubmatch(t); g != nil {
		if at, err := time.Parse("2006/01/02 15:04:05", g[1]); err == nil {
			return at, true
		}
	}
	return time.Time{}, false
}

func parseTime(s string) (time.Time, bool) {
	s = strings.Replace(s, " ", "T", 1)
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05Z0700", "2006-01-02T15:04:05.999999999Z0700"} {
		if t, err := time.Parse(f, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// stripLead removes the timestamp docker logs --timestamps puts in front.
func stripLead(line string) string {
	if g := leadRFC3339.FindStringIndex(line); g != nil {
		return line[g[1]:]
	}
	return line
}

var errNotRegular = errors.New("not a regular file")

// readTail returns the last max bytes of a regular file, starting at a line;
// cut says older content was left out.
func readTail(path string, max int64) (b []byte, cut bool, err error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, errNotRegular // a link could point anywhere the console's account reads
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	size := fi.Size()
	off := int64(0)
	if size > max {
		off, cut = size-max, true
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, false, err
	}
	b, err = io.ReadAll(io.LimitReader(f, max))
	if err != nil {
		return nil, false, err
	}
	if cut {
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	return b, cut, nil
}

// readLines reads a log source (and its .1) within max bytes, keeps the lines
// written since 'since' (lines without a time are kept: they belong to the
// entry above them), and returns them oldest first.
func readLines(src Source, since time.Time, max int64) (lines []string, dropped int, cut bool, err error) {
	var parts [][]byte
	main, cutMain, err := readTail(src.Path, max)
	if err != nil {
		return nil, 0, false, err
	}
	cut = cutMain
	if src.Rotated && !cutMain {
		if old, cutOld, e := readTail(src.Path+".1", max-int64(len(main))); e == nil {
			parts = append(parts, old)
			cut = cutOld
		}
	}
	parts = append(parts, main)
	keep := true
	for _, p := range parts {
		sc := bufio.NewScanner(bytes.NewReader(p))
		sc.Buffer(make([]byte, 64<<10), maxLine)
		for sc.Scan() {
			l := sc.Text()
			if at, ok := lineTime(l); ok {
				keep = !at.Before(since)
			}
			if !keep {
				dropped++
				continue
			}
			lines = append(lines, l)
		}
		if sc.Err() != nil {
			cut = true // a line above maxLine stops this part; what came before is kept
		}
	}
	return lines, dropped, cut, nil
}

// expand turns a folder source into one source per regular file, newest
// first, at most maxDirFiles; links and subfolders are skipped.
func expand(src Source) ([]Source, error) {
	ents, err := os.ReadDir(filepath.Clean(src.Path))
	if err != nil {
		return nil, err
	}
	type fe struct {
		name string
		mod  time.Time
	}
	var files []fe
	for _, e := range ents {
		if e.Type()&fs.ModeType != 0 || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, fe{e.Name(), info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	if len(files) > maxDirFiles {
		files = files[:maxDirFiles]
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	out := make([]Source, 0, len(files))
	for _, f := range files {
		out = append(out, Source{Name: src.Name + "/" + safeName(f.name), Path: filepath.Join(src.Path, f.name), Kind: KindLog, Role: src.Role, About: src.About})
	}
	return out, nil
}

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// safeName keeps a file name inside its folder of the zip.
func safeName(n string) string {
	n = unsafeChars.ReplaceAllString(n, "_")
	n = strings.TrimLeft(n, ".")
	if n == "" {
		n = "arquivo"
	}
	if len(n) > 80 {
		n = n[:80]
	}
	return n
}
