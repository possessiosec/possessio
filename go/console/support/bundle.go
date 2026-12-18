// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package support builds the support package of the console (S-0068,
// BK-SUP01..SUP20): one .zip with the main logs of the protected application
// and of the suite for a chosen period, a machine-readable summary of what
// was refused and why, and a guide so an AI (or a person) can find where a
// flow is stuck, what needs to be released and which business process is
// being refused. Everything is redacted before it is compressed: secrets are
// dropped, personal data becomes per-package pseudonyms. Sizes and period are
// capped so the console (128 MiB of memory) never holds more than a few MiB.
package support

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	_ "time/tzdata" // the package name uses the operator's time zone; the image has no zoneinfo
)

// Limits (BK-SUP08).
const (
	DefaultPeriod = 24 * time.Hour
	MinPeriod     = time.Hour
	MaxPeriod     = 7 * 24 * time.Hour
	PerFile       = 4 << 20  // bytes read from the end of each source
	PerJSON       = 1 << 20  // a configuration or status document
	Total         = 24 << 20 // bytes read from all sources together
	MaxZip        = 16 << 20 // compressed package; past it the build fails instead of sending half
	maxLine       = 64 << 10
	maxDirFiles   = 32
	Schema        = "possessio-support/1"
)

// Options of one package.
type Options struct {
	Now     time.Time
	Loc     *time.Location // time zone of the file name; nil = UTC
	Period  time.Duration
	Version string // the suite's version (release.env POSSESSIO_VERSION)
	Sources []Source
	// Docs are documents the console already holds (sensor state, posture):
	// name in the zip → JSON value, redacted like a JSON source.
	Docs map[string]any
	Key  []byte // 32 random bytes for the pseudonyms of this package only
	// Limits; zero = the defaults above (tests use small ones).
	PerFile, Total, MaxZip int64
}

// Manifest is manifest.json.
type Manifest struct {
	Schema       string         `json:"schema"`
	Name         string         `json:"name"`
	GeneratedAt  time.Time      `json:"generated_at"`
	TimeZone     string         `json:"time_zone"`
	PeriodStart  time.Time      `json:"period_start"`
	PeriodEnd    time.Time      `json:"period_end"`
	Version      string         `json:"suite_version"`
	VersionKnown bool           `json:"suite_version_known"`
	Limits       map[string]any `json:"limits"`
	Files        []File         `json:"files"`
	Redactions   map[string]int `json:"redactions"`
	Notes        []string       `json:"notes"`
}

// Result is a built package.
type Result struct {
	Name     string // YYYY-MM-DD_HH-MM_Possessio_vN.N.zip
	Zip      []byte
	SHA256   string
	Manifest Manifest
}

var verRe = regexp.MustCompile(`^v?(\d{1,4})\.(\d{1,4})`)

// ShortVersion turns 0.4.2 (or v0.4.2-rc1) into v0.4; false when the version is unknown.
func ShortVersion(v string) (string, bool) {
	g := verRe.FindStringSubmatch(strings.TrimSpace(v))
	if g == nil {
		return "v0.0", false
	}
	return "v" + g[1] + "." + g[2], true
}

// FileName is the package's name: YYYY-MM-DD_HH-MM_Possessio_vN.N.zip (BK-SUP02).
func FileName(now time.Time, loc *time.Location, version string) string {
	if loc == nil {
		loc = time.UTC
	}
	v, _ := ShortVersion(version)
	return now.In(loc).Format("2006-01-02_15-04") + "_Possessio_" + v + ".zip"
}

// Build reads, redacts, summarises and compresses. Nothing is written to disk.
func Build(o Options) (Result, error) {
	if len(o.Key) < 16 {
		return Result{}, errors.New("support: a random key is required")
	}
	if o.Period == 0 {
		o.Period = DefaultPeriod
	}
	if o.Period < MinPeriod || o.Period > MaxPeriod {
		return Result{}, fmt.Errorf("support: period must be between %s and %s", MinPeriod, MaxPeriod)
	}
	if o.PerFile == 0 {
		o.PerFile = PerFile
	}
	if o.Total == 0 {
		o.Total = Total
	}
	if o.MaxZip == 0 {
		o.MaxZip = MaxZip
	}
	if o.Loc == nil {
		o.Loc = time.UTC
	}
	now := o.Now.UTC()
	since := now.Add(-o.Period)
	short, known := ShortVersion(o.Version)
	name := FileName(o.Now, o.Loc, o.Version)
	folder := strings.TrimSuffix(name, ".zip") + "/"
	r := NewRedactor(o.Key)
	man := Manifest{Schema: Schema, Name: name, GeneratedAt: now, TimeZone: o.Loc.String(), PeriodStart: since, PeriodEnd: now,
		Version: strings.TrimSpace(o.Version), VersionKnown: known,
		Limits: map[string]any{"period_max_hours": int(MaxPeriod / time.Hour), "bytes_per_source": o.PerFile, "bytes_total": o.Total, "zip_max_bytes": o.MaxZip},
		Notes: []string{
			"Secrets (tokens, keys, passwords, cookies, private keys, card numbers) were removed, not hidden: they cannot be recovered from this package.",
			"Personal data (e-mail, CPF, CNPJ, public IP addresses, device and key thumbprints, account subjects, operator names) became pseudonyms such as ip4-1a2b3c4d5e; the same value has the same pseudonym inside this package only.",
			"Private, loopback and link-local addresses were kept: they name the protected servers.",
			"Each log keeps its newest lines within the per-source limit and the period; cut_at_size_limit says older lines were left out.",
		}}
	if !known {
		man.Notes = append(man.Notes, "The suite version was not configured (POSSESSIO_VERSION); the name uses "+short+".")
	}
	sum := Summary{Schema: Schema + "/summary", GeneratedAt: now, PeriodStart: since, PeriodEnd: now, Version: man.Version}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	budget := o.Total
	put := func(f *File, data []byte) error {
		h := sha256.Sum256(data)
		f.Bytes, f.SHA256 = len(data), hex.EncodeToString(h[:])
		w, err := zw.CreateHeader(&zip.FileHeader{Name: folder + f.Name, Method: zip.Deflate, Modified: now})
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	var gateLines, wafLines, wafContainer, edgeLines []string
	sources := expandAll(o.Sources, &man, &sum)
	for _, src := range sources {
		f := File{Name: src.Name, Source: src.Path, Role: src.Role, About: src.About}
		if budget < 1<<10 { // less than 1 KiB left: not worth a source cut to a few lines
			f.Missing = "total size limit reached"
			man.Files = append(man.Files, f)
			sum.Missing = append(sum.Missing, src.Name+" (total size limit)")
			continue
		}
		var data []byte
		switch src.Kind {
		case KindLog:
			lines, dropped, cut, err := readLines(src, since, min(o.PerFile, budget))
			if err != nil {
				f.Missing = reason(err)
				man.Files = append(man.Files, f)
				sum.Missing = append(sum.Missing, src.Name+" ("+f.Missing+")")
				continue
			}
			f.Lines, f.Dropped, f.Truncated = len(lines), dropped, cut
			read := int64(0)
			for _, l := range lines {
				read += int64(len(l)) + 1
			}
			budget -= read // the budget counts what was read, not what is left after redaction
			switch {
			case src.Role == RoleGate:
				gateLines = append(gateLines, lines...)
			case src.Role == RoleWAF:
				wafLines = append(wafLines, lines...)
			case src.Role == RoleEdge:
				edgeLines = append(edgeLines, lines...)
			case src.Role == RoleContainer && strings.HasPrefix(baseName(src.Name), "waf"):
				wafContainer = append(wafContainer, lines...)
			}
			var b strings.Builder
			red := make([]string, 0, len(lines))
			for _, l := range lines {
				x := r.Line(l)
				red = append(red, x)
				b.WriteString(x)
				b.WriteByte('\n')
			}
			if src.Role == RoleContainer {
				sum.Containers = append(sum.Containers, output(baseName(src.Name), red))
			}
			if src.Role == RoleApp {
				sum.Apps = append(sum.Apps, output(baseName(src.Name), red))
			}
			data = []byte(b.String())
		case KindJSON, KindEnv:
			raw, cut, err := readTail(src.Path, min(PerJSON, budget))
			if err != nil {
				f.Missing = reason(err)
				man.Files = append(man.Files, f)
				sum.Missing = append(sum.Missing, src.Name+" ("+f.Missing+")")
				continue
			}
			if cut {
				f.Missing = "larger than the document limit, left out"
				man.Files = append(man.Files, f)
				continue
			}
			if src.Kind == KindJSON {
				data = r.JSON(raw)
			} else {
				data = r.Env(raw)
			}
		}
		if src.Kind != KindLog {
			budget -= int64(len(data))
		}
		if err := put(&f, data); err != nil {
			return Result{}, err
		}
		man.Files = append(man.Files, f)
	}
	docNames := make([]string, 0, len(o.Docs))
	for n := range o.Docs {
		docNames = append(docNames, n)
	}
	sort.Strings(docNames)
	for _, n := range docNames {
		b, err := json.Marshal(o.Docs[n])
		if err != nil {
			continue
		}
		f := File{Name: n, Source: "console", Role: "state"}
		if err := put(&f, r.JSON(b)); err != nil {
			return Result{}, err
		}
		man.Files = append(man.Files, f)
	}

	if gateLines != nil {
		sum.gate(gateLines, r)
	}
	switch {
	case wafLines != nil:
		sum.waf(wafLines, r)
	case wafContainer != nil:
		sum.waf(wafContainer, r)
	}
	if edgeLines != nil {
		sum.edge(edgeLines, r)
	}
	sum.hints()
	sb, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return Result{}, err
	}
	fsum := File{Name: "resumo.json", Source: "console", Role: "summary", About: "read first: hints, blocked patterns, recent refusals"}
	if err := put(&fsum, append(sb, '\n')); err != nil {
		return Result{}, err
	}
	fg := File{Name: "LEIA-ME.md", Source: "console", Role: "guide"}
	if err := put(&fg, []byte(guide(man, sum))); err != nil {
		return Result{}, err
	}
	man.Files = append([]File{fg, fsum}, man.Files...)
	man.Redactions = r.Counts()
	mb, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return Result{}, err
	}
	w, err := zw.CreateHeader(&zip.FileHeader{Name: folder + "manifest.json", Method: zip.Deflate, Modified: now})
	if err != nil {
		return Result{}, err
	}
	if _, err := w.Write(append(mb, '\n')); err != nil {
		return Result{}, err
	}
	if err := zw.Close(); err != nil {
		return Result{}, err
	}
	if int64(buf.Len()) > o.MaxZip {
		return Result{}, fmt.Errorf("support: package of %d bytes is over the %d limit; choose a shorter period", buf.Len(), o.MaxZip)
	}
	h := sha256.Sum256(buf.Bytes())
	return Result{Name: name, Zip: buf.Bytes(), SHA256: hex.EncodeToString(h[:]), Manifest: man}, nil
}

func expandAll(in []Source, man *Manifest, sum *Summary) []Source {
	var out []Source
	for _, s := range in {
		if s.Path == "" {
			continue
		}
		if s.Kind != KindDir {
			out = append(out, s)
			continue
		}
		files, err := expand(s)
		if err != nil {
			f := File{Name: s.Name + "/", Source: s.Path, Role: s.Role, About: s.About, Missing: reason(err)}
			man.Files = append(man.Files, f)
			sum.Missing = append(sum.Missing, s.Name+"/ ("+f.Missing+")")
			continue
		}
		out = append(out, files...)
	}
	return out
}

func baseName(n string) string {
	if i := strings.LastIndexByte(n, '/'); i >= 0 {
		n = n[i+1:]
	}
	return strings.TrimSuffix(strings.TrimSuffix(n, ".log"), ".jsonl")
}

// reason says why a source is missing without the error's text (which can
// carry paths the reader does not need).
func reason(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "not found"
	case errors.Is(err, fs.ErrPermission):
		return "no permission to read"
	case errors.Is(err, errNotRegular):
		return "not a regular file (links are not followed)"
	case errors.Is(err, os.ErrInvalid):
		return "invalid path"
	}
	return "unreadable"
}
