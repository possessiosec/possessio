// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package osupdates

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func write(t *testing.T, root, rel, body string, age time.Duration) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if age > 0 {
		m := now.Add(-age)
		_ = os.Chtimes(p, m, m)
	}
}

// NT-120: dpkg and apk version order, including epochs, tildes and revisions.
func TestCompareDeb(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0.1", -1}, {"1:0.9", "2.0", 1}, {"1.0~rc1", "1.0", -1}, {"1.0~~", "1.0~", -1},
		{"2.7.4-0ubuntu1.6", "2.7.4-0ubuntu1", 1}, {"1.2a", "1.2", 1}, {"7.0.33-0ubuntu0.16.04.16", "7.0.33-0ubuntu0.16.04.16", 0},
		{"1.10", "1.9", 1}, {"0010", "10", 0}, {"2.4.18-2ubuntu3.17", "2.4.18-2ubuntu3.9", 1},
	} {
		got := CompareDeb(c.a, c.b)
		if (got < 0 && c.want >= 0) || (got > 0 && c.want <= 0) || (got == 0 && c.want != 0) {
			t.Errorf("CompareDeb(%q,%q)=%d, want sign %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCompareAPK(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.2.3-r1", "1.2.3-r0", 1}, {"1.2.3_rc1-r0", "1.2.3-r0", -1}, {"1.2.3_p1-r0", "1.2.3-r0", 1}, {"3.3.2-r0", "3.3.10-r0", -1},
	} {
		got := CompareAPK(c.a, c.b)
		if (got < 0 && c.want >= 0) || (got > 0 && c.want <= 0) || (got == 0 && c.want != 0) {
			t.Errorf("CompareAPK(%q,%q)=%d, want sign %d", c.a, c.b, got, c.want)
		}
	}
}

// NT-121: Ubuntu 16.04 past its end of support, with two pending updates, one of them from the security list.
func TestUbuntu1604Pending(t *testing.T) {
	r := t.TempDir()
	write(t, r, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"16.04\"\nPRETTY_NAME=\"Ubuntu 16.04.7 LTS\"\n", 0)
	write(t, r, "var/lib/dpkg/status", `Package: apache2
Status: install ok installed
Architecture: arm64
Version: 2.4.18-2ubuntu3.9

Package: php7.0-cli
Status: install ok installed
Architecture: arm64
Version: 7.0.33-0ubuntu0.16.04.15

Package: curl
Status: install ok installed
Architecture: arm64
Version: 7.47.0-1ubuntu2.19

Package: removed-pkg
Status: deinstall ok config-files
Architecture: arm64
Version: 1.0
`, 0)
	write(t, r, "var/lib/apt/lists/ports.ubuntu.com_ubuntu-ports_dists_xenial-updates_main_binary-arm64_Packages", `Package: apache2
Architecture: arm64
Version: 2.4.18-2ubuntu3.17

Package: curl
Architecture: arm64
Version: 7.47.0-1ubuntu2.19

Package: removed-pkg
Architecture: arm64
Version: 9.0
`, 3*24*time.Hour)
	write(t, r, "var/lib/apt/lists/ports.ubuntu.com_ubuntu-ports_dists_xenial-security_main_binary-arm64_Packages", `Package: php7.0-cli
Architecture: arm64
Version: 7.0.33-0ubuntu0.16.04.16
`, 3*24*time.Hour)
	rep := Check(r, now)
	if rep.Supported != "no" || rep.EOL != "2021-04-30" {
		t.Fatalf("support = %q eol %q, want no 2021-04-30", rep.Supported, rep.EOL)
	}
	if rep.Source != "apt" || rep.Pending != 2 || rep.Security != 1 || rep.ListsAge != 3 {
		t.Fatalf("got %+v", rep)
	}
	if len(rep.Packages) != 2 || rep.Packages[0] != "apache2" || rep.Packages[1] != "php7.0-cli" {
		t.Fatalf("packages %v", rep.Packages)
	}
}

// NT-122: paid extended support lists turn "no" into "extended"; no lists at all is "not known", never zero.
func TestExtendedAndNoLists(t *testing.T) {
	r := t.TempDir()
	write(t, r, "etc/os-release", "ID=ubuntu\nVERSION_ID=20.04\n", 0)
	write(t, r, "var/lib/dpkg/status", "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.0-6ubuntu1\n", 0)
	write(t, r, "etc/apt/sources.list.d/ubuntu-esm-infra.sources", "x", 0)
	rep := Check(r, now)
	if rep.Supported != "extended" {
		t.Fatalf("supported %q, want extended", rep.Supported)
	}
	if rep.Pending != -1 || rep.Note == "" {
		t.Fatalf("no lists must be unknown with a note, got %+v", rep)
	}
}

// NT-123: CentOS 6 without os-release; the rpm database is not read (no process), so pending is unknown.
func TestCentOS6(t *testing.T) {
	r := t.TempDir()
	write(t, r, "etc/redhat-release", "CentOS release 6.10 (Final)\n", 0)
	write(t, r, "var/lib/rpm/Packages", "x", 0)
	rep := Check(r, now)
	if rep.ID != "centos" || rep.Version != "6" || rep.Supported != "no" || rep.EOL != "2020-11-30" {
		t.Fatalf("got %+v", rep)
	}
	if rep.Source != "rpm" || rep.Pending != -1 {
		t.Fatalf("rpm must be unknown, got %+v", rep)
	}
}

// NT-124: Alpine with a cached APKINDEX (signature stream + index stream, as apk writes it).
func TestAlpine(t *testing.T) {
	r := t.TempDir()
	write(t, r, "etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n", 0)
	write(t, r, "lib/apk/db/installed", "P:musl\nV:1.2.5-r0\n\nP:openssl\nV:3.3.1-r0\n\n", 0)
	var buf bytes.Buffer
	for _, part := range []struct{ name, body string }{{".SIGN.RSA.x", "sig"}, {"APKINDEX", "P:musl\nV:1.2.5-r0\n\nP:openssl\nV:3.3.2-r0\n\n"}} {
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: part.name, Mode: 0o644, Size: int64(len(part.body))})
		_, _ = tw.Write([]byte(part.body))
		if part.name == "APKINDEX" {
			_ = tw.Close()
		} else {
			_ = tw.Flush()
		}
		_ = gz.Close()
	}
	write(t, r, "var/cache/apk/APKINDEX.abc.tar.gz", buf.String(), 24*time.Hour)
	rep := Check(r, now)
	if rep.Supported != "no" || rep.EOL != "2026-04-01" {
		t.Fatalf("alpine 3.20 support %q eol %q", rep.Supported, rep.EOL)
	}
	if rep.Source != "apk" || rep.Pending != 1 || rep.Packages[0] != "openssl" {
		t.Fatalf("got %+v", rep)
	}
}

// NT-125: a supported release; nothing is ever written on the host.
func TestSupportedReadOnly(t *testing.T) {
	r := t.TempDir()
	write(t, r, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n", 0)
	write(t, r, "var/lib/dpkg/status", "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2\n", 0)
	write(t, r, "var/lib/apt/lists/x_Packages", "Package: bash\nArchitecture: amd64\nVersion: 5.2\n", time.Hour)
	before := snapshot(t, r)
	rep := Check(r, now)
	if rep.Supported != "yes" || rep.Pending != 0 {
		t.Fatalf("got %+v", rep)
	}
	if after := snapshot(t, r); after != before {
		t.Fatal("Check changed the host tree")
	}
}

func snapshot(t *testing.T, root string) string {
	var b bytes.Buffer
	_ = filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil {
			b.WriteString(p + fi.ModTime().String() + "\n")
		}
		return nil
	})
	return b.String()
}
