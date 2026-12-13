// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package osupdates tells the operator, read-only, whether the legacy host's operating system still receives
// security fixes and how many packages have a newer version in the package lists the host already has
// (BK-N270..N276). It never runs a package manager, never refreshes the lists and never installs anything: on the
// legacy server the suite only warns (S-0040, variant A). Standard library only, Go 1.20.
package osupdates

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

// Report is the payload of the os_updates event.
type Report struct {
	ID        string   `json:"id"`
	Version   string   `json:"version"`
	Pretty    string   `json:"pretty,omitempty"`
	EOL       string   `json:"eol,omitempty"`      // end of the vendor's public support, YYYY-MM-DD; empty = not in the table
	Supported string   `json:"supported"`          // "yes", "no" (past EOL), "extended" (past EOL with ESM/ELS lists), "unknown"
	Source    string   `json:"source"`             // apt, apk, rpm, none
	Pending   int      `json:"pending"`            // packages with a newer version in the local lists; -1 = not readable
	Security  int      `json:"security"`           // of those, from a security list (apt); -1 = not known
	ListsAge  int      `json:"lists_age_days"`     // age of the newest package list; -1 = none
	Packages  []string `json:"packages,omitempty"` // first pending package names, at most MaxNames
	Note      string   `json:"note,omitempty"`

	// Upgrade advice when the system is out of support or close to it (S-0053, BK-PB10): the oldest release of the
	// same family that is still supported and the one with the longest support. Only advice: nothing is changed.
	MinSupported string `json:"min_supported,omitempty"` // e.g. "ubuntu 22.04"
	Recommend    string `json:"recommend,omitempty"`     // e.g. "ubuntu 26.04"
	RecommendEOL string `json:"recommend_eol,omitempty"` // support end of Recommend, YYYY-MM-DD

	Shirudo *Shirudo `json:"shirudo,omitempty"` // runtime shielding seen on the host (S-0053, BK-PB09)
}

// Shirudo is what the sensor can tell about Shirudo from files alone (it never runs a process, BK-N22): whether it
// is installed, and whether the kernel shows the pieces Shirudo needs. Whether its chain is intact is only known by
// running `shirudo status --check` or verifying its attestation, which the sensor does not do.
type Shirudo struct {
	Present  bool     `json:"present"`
	Evidence []string `json:"evidence,omitempty"` // files that show it is installed
	BPFLSM   bool     `json:"bpf_lsm"`            // "bpf" in the active LSM list
	TPM      bool     `json:"tpm"`                // /dev/tpmrm0 present
	Signed   bool     `json:"signed_loader"`      // kernel command line carries the Shirudo keyring options
	Ready    string   `json:"ready"`              // "yes" (the three above), "no", "unknown"
}

// MaxNames caps the package names shipped in one report.
const MaxNames = 20

// maxListBytes caps how much of the package lists is read per check (BK-N22: the sensor never weighs on the host).
const maxListBytes = 256 << 20

// eol: vendor end of public support (standard or free LTS), read 2026-11. Paid extensions (Ubuntu Pro ESM, RHEL ELS,
// Oracle Extended Support) are reported as "extended" when their package lists are present.
var eol = map[string]string{
	"ubuntu 12.04": "2017-04-28", "ubuntu 14.04": "2019-04-30", "ubuntu 16.04": "2021-04-30", "ubuntu 18.04": "2023-05-31",
	"ubuntu 20.04": "2025-05-29", "ubuntu 22.04": "2027-04-30", "ubuntu 24.04": "2029-04-30", "ubuntu 26.04": "2031-04-30",
	"debian 7": "2018-05-31", "debian 8": "2020-06-30", "debian 9": "2022-06-30", "debian 10": "2024-06-30",
	"debian 11": "2026-08-31", "debian 12": "2028-06-30", "debian 13": "2030-06-30",
	"centos 6": "2020-11-30", "centos 7": "2024-06-30", "centos 8": "2021-12-31", "centos 9": "2027-05-31",
	"rhel 6": "2020-11-30", "rhel 7": "2024-06-30", "rhel 8": "2029-05-31", "rhel 9": "2032-05-31", "rhel 10": "2035-05-31",
	"ol 6": "2021-03-01", "ol 7": "2024-12-31", "ol 8": "2029-07-31", "ol 9": "2032-06-30", "ol 10": "2035-06-30",
	"rocky 8": "2029-05-31", "rocky 9": "2032-05-31", "rocky 10": "2035-05-31",
	"almalinux 8": "2029-03-01", "almalinux 9": "2032-05-31", "almalinux 10": "2035-05-31",
	"amzn 2018.03": "2020-12-31", "amzn 2": "2026-06-30", "amzn 2023": "2029-06-30",
	"opensuse-leap 15.5": "2024-12-31", "opensuse-leap 15.6": "2025-12-31", "opensuse-leap 16.0": "2027-10-31",
	"sles 12.5": "2024-10-31", "sles 15.7": "2031-07-31",
	"alpine 3.12": "2022-05-01", "alpine 3.16": "2024-05-23", "alpine 3.18": "2025-05-09", "alpine 3.19": "2025-11-01",
	"alpine 3.20": "2026-04-01", "alpine 3.21": "2026-11-01", "alpine 3.22": "2027-05-01", "alpine 3.23": "2027-11-01",
}

// Check reads the host under root ("/" on a real host) and returns the report. It does not fail: what cannot be
// read becomes -1 and a note.
func Check(root string, now time.Time) Report {
	// Every read goes through an fs.FS rooted at the host tree: relative names only, nothing outside root.
	fsys := os.DirFS(root)
	r := Report{Pending: -1, Security: -1, ListsAge: -1, Supported: "unknown", Source: "none"}
	osr := readKV(fsys, "etc/os-release")
	if len(osr) == 0 {
		osr = readKV(fsys, "usr/lib/os-release")
	}
	r.ID, r.Version, r.Pretty = osr["ID"], osr["VERSION_ID"], osr["PRETTY_NAME"]
	if r.ID == "" { // CentOS and RHEL 6 have no os-release
		if b, err := readCapped(fsys, "etc/redhat-release", 4096); err == nil {
			r.Pretty = strings.TrimSpace(string(b))
			r.ID, r.Version = redhatRelease(r.Pretty)
		}
	}
	r.EOL = lookupEOL(r.ID, r.Version)
	r.MinSupported, r.Recommend, r.RecommendEOL = advise(r.ID, r.Version, now)
	r.Shirudo = shirudo(fsys)
	if r.EOL != "" {
		r.Supported = "yes"
		if now.Format("2006-01-02") > r.EOL {
			r.Supported = "no"
			if extended(fsys, r.ID) {
				r.Supported = "extended"
			}
		}
	}
	switch {
	case exists(fsys, "var/lib/dpkg/status"):
		r.Source = "apt"
		aptPending(fsys, now, &r)
	case exists(fsys, "lib/apk/db/installed"):
		r.Source = "apk"
		apkPending(fsys, now, &r)
	case exists(fsys, "var/lib/rpm"):
		r.Source = "rpm"
		r.Note = "rpm database is not read without running rpm; pending updates not known"
	}
	return r
}

// successor: families with no stable release left to move to go to a compatible distribution (CentOS Stream is
// a rolling preview, not an upgrade target).
var successor = map[string]string{"centos": "rocky"}

// advise returns the oldest release of the family that still has more than a year of support and the one with the
// longest support, when the host's release is out of support, unknown to the table, or ends support within a year.
// When no release has a year left, any release still in support counts. Empty when the host is already on a release
// with more than a year left, or the family is unknown.
func advise(id, version string, now time.Time) (min, best, bestEOL string) {
	if id == "" {
		return "", "", ""
	}
	year := now.AddDate(1, 0, 0).Format("2006-01-02")
	if cur := lookupEOL(id, version); cur != "" && cur > year {
		return "", "", ""
	}
	fam := id
	if successor[id] != "" {
		fam = successor[id]
	}
	for _, floor := range []string{year, now.Format("2006-01-02")} {
		minEOL := ""
		for k, d := range eol {
			kid, kv, _ := strings.Cut(k, " ")
			if kid != fam || d <= floor || k == id+" "+version {
				continue
			}
			if d > bestEOL || (d == bestEOL && kv > strings.TrimPrefix(best, fam+" ")) {
				best, bestEOL = k, d
			}
			if minEOL == "" || d < minEOL {
				min, minEOL = k, d
			}
		}
		if best != "" {
			return min, best, bestEOL
		}
	}
	return "", "", ""
}

// shirudo reads only files: installed units or directories, the LSM list, the TPM device and the command line.
func shirudo(fsys fs.FS) *Shirudo {
	s := &Shirudo{Ready: "unknown"}
	for _, p := range []string{"etc/shirudo", "var/lib/shirudo", "usr/lib/shirudo",
		"etc/systemd/system/shirudo-keepalive.service", "usr/lib/systemd/system/shirudo-keepalive.service",
		"usr/lib/systemd/system/shirudo-initrd.service", "usr/local/bin/shirudo", "usr/bin/shirudo"} {
		if exists(fsys, p) {
			s.Present = true
			s.Evidence = append(s.Evidence, "/"+p)
		}
	}
	lsm, errL := readCapped(fsys, "sys/kernel/security/lsm", 512)
	if errL == nil {
		for _, f := range strings.Split(strings.TrimSpace(string(lsm)), ",") {
			if f == "bpf" {
				s.BPFLSM = true
			}
		}
	}
	s.TPM = exists(fsys, "dev/tpmrm0")
	cmd, errC := readCapped(fsys, "proc/cmdline", 4096)
	if errC == nil {
		s.Signed = strings.Contains(string(cmd), "bpf.keyring_unsealed=")
	}
	switch {
	case s.BPFLSM && s.TPM && s.Signed:
		s.Ready = "yes"
	case errL == nil && errC == nil:
		s.Ready = "no"
	}
	if !s.Present && s.Ready == "unknown" {
		return nil
	}
	return s
}

func lookupEOL(id, version string) string {
	if id == "" {
		return ""
	}
	if d, ok := eol[id+" "+version]; ok {
		return d
	}
	major := version
	if i := strings.IndexByte(version, '.'); i > 0 {
		major = version[:i]
	}
	if d, ok := eol[id+" "+major]; ok && id != "ubuntu" && id != "alpine" && id != "opensuse-leap" {
		return d
	}
	if id == "alpine" { // 3.20.3 -> 3.20
		if p := strings.SplitN(version, ".", 3); len(p) >= 2 {
			return eol[id+" "+p[0]+"."+p[1]]
		}
	}
	return ""
}

func redhatRelease(s string) (id, version string) {
	l := strings.ToLower(s)
	switch {
	case strings.HasPrefix(l, "centos"):
		id = "centos"
	case strings.HasPrefix(l, "red hat"):
		id = "rhel"
	case strings.HasPrefix(l, "oracle"):
		id = "ol"
	default:
		return "", ""
	}
	for _, f := range strings.Fields(l) {
		if f != "" && f[0] >= '0' && f[0] <= '9' {
			if i := strings.IndexByte(f, '.'); i > 0 {
				return id, f[:i]
			}
			return id, f
		}
	}
	return id, ""
}

// extended: paid extended support lists present (Ubuntu Pro ESM, CentOS/RHEL ELS repositories).
func extended(fsys fs.FS, id string) bool {
	var pats []string
	switch id {
	case "ubuntu":
		pats = []string{"etc/apt/sources.list.d/*esm*", "var/lib/apt/lists/*esm*"}
	case "centos", "rhel", "ol":
		pats = []string{"etc/yum.repos.d/*els*", "etc/yum.repos.d/*extended*"}
	}
	for _, p := range pats {
		if m, _ := fs.Glob(fsys, p); len(m) > 0 {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------------------------------- apt

func aptPending(fsys fs.FS, now time.Time, r *Report) {
	installed := map[string]string{} // name:arch -> version
	parseStanzas(fsys, "var/lib/dpkg/status", func(f map[string]string) {
		if strings.HasSuffix(f["Status"], " installed") && f["Package"] != "" {
			installed[f["Package"]+":"+f["Architecture"]] = f["Version"]
		}
	})
	lists, _ := fs.Glob(fsys, "var/lib/apt/lists/*_Packages")
	sort.Strings(lists)
	newest, budget := time.Time{}, int64(maxListBytes)
	cand, sec := map[string]string{}, map[string]bool{}
	for _, l := range lists {
		st, err := fs.Stat(fsys, l)
		if err != nil {
			continue
		}
		if budget -= st.Size(); budget < 0 {
			r.Note = "package lists larger than the read budget; count may be low"
			break
		}
		if st.ModTime().After(newest) {
			newest = st.ModTime()
		}
		security := strings.Contains(path.Base(l), "security")
		parseStanzas(fsys, l, func(f map[string]string) {
			k := f["Package"] + ":" + f["Architecture"]
			iv, ok := installed[k]
			if !ok {
				if iv, ok = installed[f["Package"]+":all"]; !ok {
					return
				}
				k = f["Package"] + ":all"
			}
			if CompareDeb(f["Version"], iv) > 0 {
				if c := cand[k]; c == "" || CompareDeb(f["Version"], c) > 0 {
					cand[k] = f["Version"]
				}
				if security {
					sec[k] = true
				}
			}
		})
	}
	if len(lists) == 0 {
		r.Note = "no package lists on the host (apt-get update never ran); pending updates not known"
		return
	}
	r.ListsAge = int(now.Sub(newest).Hours() / 24)
	finish(r, cand, len(sec))
	if r.ListsAge > 7 && r.Note == "" {
		r.Note = "package lists are old; the host may have more pending updates than counted"
	}
}

func finish(r *Report, cand map[string]string, security int) {
	r.Pending = len(cand)
	if security >= 0 {
		r.Security = security
	}
	names := make([]string, 0, len(cand))
	for k := range cand {
		names = append(names, strings.SplitN(k, ":", 2)[0])
	}
	sort.Strings(names)
	if len(names) > MaxNames {
		names = names[:MaxNames]
	}
	r.Packages = names
}

// parseStanzas reads RFC 822 style stanzas (dpkg status, apt Packages), calling fn for each with the single-line
// fields only.
func parseStanzas(fsys fs.FS, name string, fn func(map[string]string)) {
	f, err := fsys.Open(name)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }() // read only: a close error changes nothing
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	cur := map[string]string{}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if len(cur) > 0 {
				fn(cur)
				cur = map[string]string{}
			}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		if i := strings.IndexByte(line, ':'); i > 0 {
			switch k := line[:i]; k {
			case "Package", "Version", "Architecture", "Status":
				cur[k] = strings.TrimSpace(line[i+1:])
			}
		}
	}
	if len(cur) > 0 {
		fn(cur)
	}
}

// CompareDeb compares two Debian versions ([epoch:]upstream[-revision]) as dpkg does: <0, 0 or >0.
func CompareDeb(a, b string) int {
	ea, ua, ra := splitDeb(a)
	eb, ub, rb := splitDeb(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ra, rb)
}

func splitDeb(v string) (epoch int, upstream, revision string) {
	if i := strings.IndexByte(v, ':'); i > 0 {
		for _, c := range v[:i] {
			if c < '0' || c > '9' {
				break
			}
			epoch = epoch*10 + int(c-'0')
		}
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// order is dpkg's: digits and the end of the string sort as 0, letters by value, '~' before everything, others after.
func order(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case isDigit(c):
		return 0
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return int(c)
	case c == '~':
		return -1
	}
	return int(c) + 256
}

// verrevcmp is dpkg's algorithm: alternate non-digit runs (by order) and digit runs (by value).
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := order(a, i), order(b, j)
			if ac != bc {
				return ac - bc
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		first := 0
		for i < len(a) && isDigit(a[i]) && j < len(b) && isDigit(b[j]) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if first != 0 {
			return first
		}
	}
	return 0
}

// ---------------------------------------------------------------------------------------------------- apk

func apkPending(fsys fs.FS, now time.Time, r *Report) {
	installed := map[string]string{}
	parseAPK(fsys, "lib/apk/db/installed", nil, func(p, v string) { installed[p] = v })
	idx, _ := fs.Glob(fsys, "var/cache/apk/APKINDEX.*.tar.gz")
	if len(idx) == 0 {
		r.Note = "no APKINDEX cached on the host (apk update never ran); pending updates not known"
		return
	}
	newest := time.Time{}
	cand := map[string]string{}
	for _, p := range idx {
		st, err := fs.Stat(fsys, p)
		if err != nil {
			continue
		}
		if st.ModTime().After(newest) {
			newest = st.ModTime()
		}
		f, err := fsys.Open(p)
		if err != nil {
			continue
		}
		parseAPKIndex(f, func(name, v string) {
			if iv, ok := installed[name]; ok && CompareAPK(v, iv) > 0 {
				if c := cand[name]; c == "" || CompareAPK(v, c) > 0 {
					cand[name] = v
				}
			}
		})
		_ = f.Close() // read only
	}
	r.ListsAge = int(now.Sub(newest).Hours() / 24)
	finish(r, cand, -1)
}

func parseAPKIndex(rd io.Reader, fn func(name, version string)) {
	gz, err := gzip.NewReader(rd)
	if err != nil {
		return
	}
	defer func() { _ = gz.Close() }()
	gz.Multistream(true) // APKINDEX is a signature stream followed by the index stream
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err != nil {
			return
		}
		if h.Name == "APKINDEX" {
			parseAPK(nil, "", io.LimitReader(tr, maxListBytes), fn)
			return
		}
	}
}

// parseAPK reads the "P:name" / "V:version" records of an apk database or index, from a path or a reader.
func parseAPK(fsys fs.FS, name string, rd io.Reader, fn func(name, version string)) {
	if rd == nil {
		f, err := fsys.Open(name)
		if err != nil {
			return
		}
		defer func() { _ = f.Close() }() // read only
		rd = f
	}
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var p, v string
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if p != "" && v != "" {
				fn(p, v)
			}
			p, v = "", ""
		case strings.HasPrefix(line, "P:"):
			p = line[2:]
		case strings.HasPrefix(line, "V:"):
			v = line[2:]
		}
	}
	if p != "" && v != "" {
		fn(p, v)
	}
}

// CompareAPK compares apk versions (digits.letter_suffix-rN): numeric parts, then letter, then -r release.
// Suffixes (_alpha, _beta, _pre, _rc before the release; _p after) follow apk's order.
func CompareAPK(a, b string) int {
	va, ra := cutRel(a)
	vb, rb := cutRel(b)
	if c := cmpAPKVer(va, vb); c != 0 {
		return c
	}
	return ra - rb
}

func cutRel(v string) (string, int) {
	if i := strings.LastIndex(v, "-r"); i >= 0 {
		n := 0
		for _, c := range v[i+2:] {
			if c < '0' || c > '9' {
				return v, 0
			}
			n = n*10 + int(c-'0')
		}
		return v[:i], n
	}
	return v, 0
}

var suffixRank = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "": 0, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

func cmpAPKVer(a, b string) int {
	sa, sb := "", ""
	if i := strings.IndexByte(a, '_'); i >= 0 {
		a, sa = a[:i], a[i+1:]
	}
	if i := strings.IndexByte(b, '_'); i >= 0 {
		b, sb = b[:i], b[i+1:]
	}
	if c := CompareDeb(a, b); c != 0 {
		return c
	}
	na, nb := strings.TrimRight(sa, "0123456789"), strings.TrimRight(sb, "0123456789")
	if c := suffixRank[na] - suffixRank[nb]; c != 0 {
		return c
	}
	return CompareDeb(sa[len(na):], sb[len(nb):])
}

// ---------------------------------------------------------------------------------------------------- files

func readKV(fsys fs.FS, name string) map[string]string {
	b, err := readCapped(fsys, name, 64<<10)
	if err != nil {
		return nil
	}
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(l, '='); i > 0 {
			m[strings.TrimSpace(l[:i])] = strings.Trim(strings.TrimSpace(l[i+1:]), `"'`)
		}
	}
	return m
}

func readCapped(fsys fs.FS, name string, max int64) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read only
	return io.ReadAll(io.LimitReader(f, max))
}

func exists(fsys fs.FS, name string) bool { _, err := fs.Stat(fsys, name); return err == nil }
