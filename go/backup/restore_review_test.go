// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type rawFile struct {
	name string
	kind byte
	data string
}

// rawPack builds a payload by hand: the manifest, then the files as given, so a test can break what pack never would.
func rawPack(t *testing.T, m Manifest, files ...rawFile) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	mb, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	files = append([]rawFile{{manifestTar, tar.TypeReg, string(mb)}}, files...)
	for _, f := range files {
		h := &tar.Header{Name: f.name, Typeflag: f.kind, Mode: 0o600, Format: tar.FormatPAX}
		if f.kind == tar.TypeReg {
			h.Size = int64(len(f.data))
		} else {
			h.Linkname = "/etc/passwd"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if f.kind == tar.TypeReg {
			if _, err := tw.Write([]byte(f.data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// BK-BKP11: a signed copy whose manifest repeats a path, carries a mode above 0777 (setuid, setgid, sticky) or a
// negative owner, lists a file it does not hold, or holds a link or another non-regular member is refused whole.
func TestManifestRefusesWhatPackNeverWrites(t *testing.T) {
	l := newEnv(t).o.Layout
	ok := Entry{Path: "config/apps.env", Mode: 0o644, Size: 2, SHA256: sum("A\n")}
	good := rawPack(t, Manifest{V: 1, Entries: []Entry{ok}}, rawFile{"config/apps.env", tar.TypeReg, "A\n"})
	if _, err := unpack(l, good); err != nil {
		t.Fatalf("well-formed payload refused: %v", err)
	}
	with := func(f func(*Entry)) Entry { e := ok; f(&e); return e }
	for name, p := range map[string][]byte{
		"repeated path": rawPack(t, Manifest{V: 1, Entries: []Entry{ok, ok}}, rawFile{"config/apps.env", tar.TypeReg, "A\n"}),
		"setuid mode":   rawPack(t, Manifest{V: 1, Entries: []Entry{with(func(e *Entry) { e.Mode = 0o4755 })}}, rawFile{"config/apps.env", tar.TypeReg, "A\n"}),
		"sticky mode":   rawPack(t, Manifest{V: 1, Entries: []Entry{with(func(e *Entry) { e.Mode = 0o1000 })}}, rawFile{"config/apps.env", tar.TypeReg, "A\n"}),
		"negative uid":  rawPack(t, Manifest{V: 1, Entries: []Entry{with(func(e *Entry) { e.UID = -1 })}}, rawFile{"config/apps.env", tar.TypeReg, "A\n"}),
		"negative gid":  rawPack(t, Manifest{V: 1, Entries: []Entry{with(func(e *Entry) { e.GID = -1 })}}, rawFile{"config/apps.env", tar.TypeReg, "A\n"}),
		"file missing":  rawPack(t, Manifest{V: 1, Entries: []Entry{ok, {Path: "config/host.env", Mode: 0o644, SHA256: sum("H\n")}}}, rawFile{"config/apps.env", tar.TypeReg, "A\n"}),
		"link member":   rawPack(t, Manifest{V: 1, Entries: []Entry{{Path: "config/apps.env", Mode: 0o644, SHA256: sum("")}}}, rawFile{"config/apps.env", tar.TypeSymlink, ""}),
		"file extra":    rawPack(t, Manifest{V: 1, Entries: []Entry{ok}}, rawFile{"config/apps.env", tar.TypeReg, "A\n"}, rawFile{"config/host.env", tar.TypeReg, "H\n"}),
	} {
		if _, err := unpack(l, p); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v; want ErrFormat", name, err)
		}
	}
}

// ST-1131: the frame around the ciphertext is checked before any key is used: magic, header length, header version.
// Each broken frame is built from a real copy, so only the frame check can refuse it as ErrFormat (the signature would
// refuse it too, as ErrSignature).
func TestFrameRefused(t *testing.T) {
	e := newEnv(t)
	e.init()
	b := e.file(e.run(ReasonManual).Made.Name)
	fixed := len(magic) + 4
	n := int(binary.BigEndian.Uint32(b[len(magic):fixed]))
	hdr, rest := b[fixed:fixed+n], b[fixed+n:]
	badMagic := append([]byte(strings.Replace(magic, "1", "2", 1)), b[len(magic):]...)
	padded := append(bytes.Clone(hdr), bytes.Repeat([]byte(" "), maxHeader+1-len(hdr))...)
	if _, err := parseHeader(padded); err != nil {
		t.Fatalf("padded header does not parse, the case proves nothing: %v", err)
	}
	big := append(append(append([]byte(magic), binary.BigEndian.AppendUint32(nil, maxHeader+1)...), padded...), rest...)
	for name, c := range map[string][]byte{"magic": badMagic, "header length": big} {
		if _, _, _, err := split(c); !errors.Is(err, ErrFormat) {
			t.Errorf("split, %s: %v", name, err)
		}
	}
	if _, err := readHeader(bytes.NewReader(big)); !errors.Is(err, ErrFormat) {
		t.Errorf("readHeader, header length: %v", err)
	}
	if _, err := readHeader(bytes.NewReader(b)); err != nil {
		t.Errorf("readHeader, real copy: %v", err)
	}
	for _, h := range []string{`{"v":2}`, `{"v":0}`, `{"v":1,"v":1}`} {
		if _, err := parseHeader([]byte(h)); !errors.Is(err, ErrFormat) {
			t.Errorf("header %s accepted", h)
		}
	}
	if _, err := parseHeader([]byte(`{"v":1}`)); err != nil {
		t.Errorf("header v1 refused: %v", err)
	}
}

// ReadFile reads up to MaxFile and refuses a larger file without keeping it.
func TestReadFileLimit(t *testing.T) {
	d := t.TempDir()
	for n, want := range map[int64]bool{MaxFile: true, MaxFile + 1: false} {
		p := filepath.Join(d, "c.pbk")
		f, err := os.Create(filepath.Clean(p))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(n); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		b, err := ReadFile(p)
		if want && (err != nil || int64(len(b)) != n) || !want && !errors.Is(err, ErrFormat) {
			t.Errorf("%d bytes: %d %v", n, len(b), err)
		}
	}
}

// BK-BKP12: which existing files a restore keeps, and why.
func TestBoundFiles(t *testing.T) {
	for _, c := range []struct {
		path string
		same bool
		db   bool // the database of the copy comes back too
		why  string
	}{
		{"config/host.env", false, false, "this_server"},
		{"config/host.env", false, true, "this_server"},
		{"config/host.env", true, false, ""},
		{"config/secrets/postgres-gate-password", true, false, "database"},
		{"config/secrets/postgres-gate-password", true, true, ""}, // it must match the accounts of the copy (BK-BKP23)
		{"config/secrets/postgres-gate-user", true, false, ""},
		{"config/secrets/redis-gate-password", true, false, ""},
		{"config/secrets/vault-token", true, false, "vault"},
		{"config/secrets/vault-token", true, true, "vault"}, // issued again at every start
		{"config/relay/gate-jwks.json", true, true, "vault"},
		{"config/relay/other.json", true, false, ""},
	} {
		if got := bound(c.path, c.same, c.db); got != c.why {
			t.Errorf("bound(%q, %t, %t) = %q, want %q", c.path, c.same, c.db, got, c.why)
		}
	}
}

// A file larger than a copy holds is left out and named, never cut.
func TestTooLargeFileSkipped(t *testing.T) {
	e := newEnv(t)
	f, err := os.Create(e.dir + "/etc/huge.bin")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxFileSize + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	s, err := collect(e.o.Layout, "m1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, in := s.data["config/huge.bin"]; in || len(s.Skipped) != 1 || s.Skipped[0] != (Skip{"config/huge.bin", "too_large"}) {
		t.Errorf("skipped %v", s.Skipped)
	}
}

// BK-BKP10, BK-BKP12: the plan compares mode and owner, refuses a link where the copy has a file, lists only files as
// extra, and never calls a server without a machine id the same machine; the restore gives folders the copy's mode.
func TestPlanDetails(t *testing.T) {
	e := newEnv(t)
	e.o.Machine = ""
	rec := e.init()
	b := e.file(e.run(ReasonManual).Made.Name)
	p, err := NewPlan(rec, b, e.o.Layout, "", "0.1.24", false, DataAuto)
	if err != nil {
		t.Fatal(err)
	}
	if p.SameMachine {
		t.Error("two servers without a machine id taken for the same machine")
	}
	if err := os.Chmod(e.dir+"/etc/apps.env", 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.dir+"/etc/emptydir", 0o750); err != nil {
		t.Fatal(err)
	}
	p, err = NewPlan(rec, b, e.o.Layout, "", "0.1.24", false, DataAuto)
	if err != nil {
		t.Fatal(err)
	}
	if do(p, "config/apps.env") != ActChange {
		t.Errorf("mode changed, plan says %q", do(p, "config/apps.env"))
	}
	if do(p, "config/emptydir") != "" {
		t.Errorf("folder listed as %q", do(p, "config/emptydir"))
	}
	if err := os.Remove(e.dir + "/etc/apps.env"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(e.dir+"/etc/host.env", e.dir+"/etc/apps.env"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPlan(rec, b, e.o.Layout, "", "0.1.24", false, DataAuto); err == nil {
		t.Error("link in place of a file accepted")
	}
	n := Layout{Config: e.dir + "/n/etc", Console: e.dir + "/n/console", Install: e.dir + "/n/install"}
	p, err = NewPlan(rec, b, n, "", "0.1.24", false, DataAuto)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Apply(os.Getuid() == 0, nil); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(e.dir + "/n/etc/secrets"); err != nil || fi.Mode().Perm() != 0o750 {
		t.Errorf("restored folder: %v %v", fi, err)
	}
}
