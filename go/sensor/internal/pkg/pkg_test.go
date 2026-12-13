// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pkg

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	"strings"
	"testing"
	"time"
)

func spec(t *testing.T, arch string) Spec {
	return Spec{
		Name: "possessio-sensor", Version: "0.1.0", Release: "1", Arch: arch,
		Summary: "Possessio host sensor", Description: "Read-only host sensor.", License: "Apache-2.0",
		Maintainer: "Possessio <noreply@example.invalid>", URL: "https://possessio.example.invalid",
		Time: time.Unix(1_800_000_000, 0),
		Files: []File{
			{Dst: "/usr/bin/possessio-sensor", Mode: 0o755, Body: []byte("\x7fELF fake binary")},
			{Dst: "/etc/possessio-sensor/sensor.json.example", Mode: 0o640, Body: []byte("{}\n"), Config: true},
			{Dst: "/var/lib/possessio-sensor", Mode: 0o700, Dir: true},
		},
		PostInstall: "#!/bin/sh\nexit 0\n",
	}
}

func TestArchNames(t *testing.T) {
	for _, c := range []struct{ goarch, deb, rpm, apk string }{
		{"amd64", "amd64", "x86_64", "x86_64"},
		{"386", "i386", "i686", "x86"},
		{"arm64", "arm64", "aarch64", "aarch64"},
		{"armv7", "armhf", "armv7hl", "armv7"},
	} {
		a, err := ArchOf(c.goarch)
		if err != nil || a.Deb != c.deb || a.RPM != c.rpm || a.APK != c.apk {
			t.Errorf("%s: %+v %v", c.goarch, a, err)
		}
	}
	if _, err := ArchOf("mips"); err == nil {
		t.Fatal("unknown arch accepted")
	}
}

func readTarGz(t *testing.T, b []byte) map[string]*tar.Header {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	zr.Multistream(false)
	tr := tar.NewReader(zr)
	out := map[string]*tar.Header{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = h
	}
	return out
}

func tarFile(t *testing.T, b []byte, name string) []byte {
	zr, _ := gzip.NewReader(bytes.NewReader(b))
	zr.Multistream(false)
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("%s not found: %v", name, err)
		}
		if h.Name == name {
			c, _ := io.ReadAll(tr)
			return c
		}
	}
}

func arMembers(t *testing.T, b []byte) map[string][]byte {
	if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
		t.Fatal("not an ar archive")
	}
	b = b[8:]
	out := map[string][]byte{}
	var order []string
	for len(b) >= 60 {
		name := strings.TrimRight(strings.TrimSpace(string(b[0:16])), "/")
		var size int
		for _, c := range strings.TrimSpace(string(b[48:58])) {
			size = size*10 + int(c-'0')
		}
		out[name] = b[60 : 60+size]
		order = append(order, name)
		b = b[60+size:]
		if size%2 == 1 {
			b = b[1:]
		}
	}
	if strings.Join(order, ",") != "debian-binary,control.tar.gz,data.tar.gz" {
		t.Fatalf("member order %v", order)
	}
	return out
}

// NT-43 (BK-N17): deb layout, control fields, conffiles and modes.
func TestDeb(t *testing.T) {
	var buf bytes.Buffer
	if err := Deb(&buf, spec(t, "armv7")); err != nil {
		t.Fatal(err)
	}
	m := arMembers(t, buf.Bytes())
	if string(m["debian-binary"]) != "2.0\n" {
		t.Fatal("debian-binary")
	}
	control := string(tarFile(t, m["control.tar.gz"], "./control"))
	for _, want := range []string{"Package: possessio-sensor\n", "Version: 0.1.0-1\n", "Architecture: armhf\n", "Description: Possessio host sensor\n Read-only host sensor.\n"} {
		if !strings.Contains(control, want) {
			t.Errorf("control missing %q:\n%s", want, control)
		}
	}
	if strings.Contains(control, "Depends:") {
		t.Fatal("a self-contained package declares no dependency")
	}
	if string(tarFile(t, m["control.tar.gz"], "./conffiles")) != "/etc/possessio-sensor/sensor.json.example\n" {
		t.Fatal("conffiles")
	}
	data := readTarGz(t, m["data.tar.gz"])
	if h := data["./usr/bin/possessio-sensor"]; h == nil || h.Mode&0o777 != 0o755 || h.Uid != 0 || !h.ModTime.Equal(time.Unix(1_800_000_000, 0)) {
		t.Fatalf("binary entry %+v", h)
	}
	if h := data["./var/lib/possessio-sensor/"]; h == nil || h.Typeflag != tar.TypeDir {
		t.Fatalf("state dir %+v", data)
	}
	if h := data["./usr/"]; h == nil {
		t.Fatal("parent directories must be listed")
	}
	// md5sums é opcional: o dpkg >= 1.16.3 gera as somas no unpack (deb-md5sums(5)); o pacote não leva MD5.
	if _, ok := readTarGz(t, m["control.tar.gz"])["./md5sums"]; ok {
		t.Fatal("o .deb não deve trazer md5sums")
	}
}

// NT-43 (BK-N17): apk segments, .PKGINFO and datahash over the data stream.
func TestAPK(t *testing.T) {
	var buf bytes.Buffer
	if err := APK(&buf, spec(t, "arm64")); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	// The first gzip member is the control segment.
	br := bufio.NewReader(bytes.NewReader(b))
	zr, err := gzip.NewReader(br)
	if err != nil {
		t.Fatal(err)
	}
	zr.Multistream(false)
	ctl, _ := io.ReadAll(zr)
	rest, _ := io.ReadAll(br)
	if bytes.HasSuffix(ctl, make([]byte, 1024)) {
		t.Fatal("control segment keeps the end-of-archive blocks")
	}
	tr := tar.NewReader(bytes.NewReader(ctl))
	var info, post string
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		c, _ := io.ReadAll(tr)
		switch h.Name {
		case ".PKGINFO":
			info = string(c)
		case ".post-install":
			post = string(c)
		}
	}
	h := sha256.Sum256(rest)
	for _, want := range []string{"pkgname = possessio-sensor\n", "pkgver = 0.1.0-r1\n", "arch = aarch64\n", "datahash = " + hex.EncodeToString(h[:]) + "\n"} {
		if !strings.Contains(info, want) {
			t.Errorf(".PKGINFO missing %q:\n%s", want, info)
		}
	}
	if strings.Contains(info, "depend = ") {
		t.Fatal("a self-contained package declares no dependency")
	}
	if post == "" {
		t.Fatal("post-install script missing")
	}
	zr2, err := gzip.NewReader(bytes.NewReader(rest))
	if err != nil {
		t.Fatal(err)
	}
	tr2 := tar.NewReader(zr2)
	found := false
	for {
		h, err := tr2.Next()
		if err != nil {
			break
		}
		if h.Name == "usr/bin/possessio-sensor" {
			found = h.PAXRecords["APK-TOOLS.checksum.SHA1"] != ""
		}
	}
	if !found {
		t.Fatal("binary without the per-file checksum apk verifies")
	}
}

type rpmHeader struct {
	tags map[int32][]byte
	typ  map[int32]int32
	cnt  map[int32]int32
	size int
}

func parseHeader(t *testing.T, b []byte) rpmHeader {
	t.Helper()
	if !bytes.Equal(b[:4], []byte{0x8e, 0xad, 0xe8, 0x01}) {
		t.Fatalf("header magic %x", b[:4])
	}
	n := int(binary.BigEndian.Uint32(b[8:]))
	hs := int(binary.BigEndian.Uint32(b[12:]))
	store := b[16+16*n : 16+16*n+hs]
	h := rpmHeader{tags: map[int32][]byte{}, typ: map[int32]int32{}, cnt: map[int32]int32{}, size: 16 + 16*n + hs}
	prev := int32(-1)
	for i := 0; i < n; i++ {
		e := b[16+16*i:]
		tag := be32(e)
		off := be32(e[8:])
		if i > 1 && off < prev { // entry 0 is the region, whose trailer sits at the end
			t.Fatalf("data offsets must not decrease (tag %d)", tag)
		}
		prev = off
		h.typ[tag] = be32(e[4:])
		h.cnt[tag] = be32(e[12:])
		h.tags[tag] = store[off:]
	}
	return h
}

func (h rpmHeader) str(tag int32) string {
	b := h.tags[tag]
	return string(b[:bytes.IndexByte(b, 0)])
}

// NT-43 (BK-N17): rpm lead, signature and header regions, digests and the
// binary-package marker that rpm checks.
func TestRPM(t *testing.T) {
	var buf bytes.Buffer
	if err := RPM(&buf, spec(t, "amd64")); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if !bytes.Equal(b[:4], []byte{0xed, 0xab, 0xee, 0xdb}) {
		t.Fatal("lead magic")
	}
	sig := parseHeader(t, b[96:])
	if _, ok := sig.tags[62]; !ok {
		t.Fatal("signature region tag 62 missing")
	}
	off := 96 + sig.size
	off += (8 - off%8) % 8
	hdr := parseHeader(t, b[off:])
	rest := b[off+hdr.size:]
	if _, ok := hdr.tags[63]; !ok {
		t.Fatal("header region tag 63 missing")
	}
	if hdr.str(1000) != "possessio-sensor" || hdr.str(1022) != "x86_64" || hdr.str(1021) != "linux" {
		t.Fatalf("name/arch/os %q %q %q", hdr.str(1000), hdr.str(1022), hdr.str(1021))
	}
	if _, ok := hdr.tags[1044]; !ok {
		t.Fatal("SOURCERPM missing: rpm would take it for a source package")
	}
	hb := b[off : off+hdr.size]
	h256 := sha256.Sum256(hb)
	if sig.str(273) != hex.EncodeToString(h256[:]) {
		t.Fatal("signature SHA256 of the header")
	}
	// Sem RPMSIGTAG_MD5 (1004); o SHA-1 do header (269) fica para a checagem do rpm < 4.14.
	if _, ok := sig.tags[1004]; ok {
		t.Fatal("o rpm não deve trazer RPMSIGTAG_MD5 (1004)")
	}
	if _, ok := sig.tags[269]; !ok {
		t.Fatal("RPMSIGTAG_SHA1 (269) ausente")
	}
	if int(binary.BigEndian.Uint32(sig.tags[1000])) != hdr.size+len(rest) {
		t.Fatal("signature SIZE")
	}
	p256 := sha256.Sum256(rest)
	if hdr.str(5092) != hex.EncodeToString(p256[:]) {
		t.Fatal("payload digest")
	}
	zr, err := gzip.NewReader(bytes.NewReader(rest))
	if err != nil {
		t.Fatal(err)
	}
	cpio, _ := io.ReadAll(zr)
	for _, want := range []string{"070701", "./usr/bin/possessio-sensor\x00", "./var/lib/possessio-sensor\x00", "TRAILER!!!\x00"} {
		if !bytes.Contains(cpio, []byte(want)) {
			t.Errorf("payload missing %q", want)
		}
	}
	if hdr.cnt[1117] != 3 || hdr.cnt[1030] != 3 {
		t.Fatalf("file count %d", hdr.cnt[1117])
	}
	if strings.Contains(string(b), "Requires") {
		t.Fatal("unexpected requires")
	}
}

// BK-N17: two builds of the same input are identical.
func TestReproducible(t *testing.T) {
	for name, f := range map[string]func(io.Writer, Spec) error{"deb": Deb, "rpm": RPM, "apk": APK, "tar": Tar} {
		var a, b bytes.Buffer
		if err := f(&a, spec(t, "amd64")); err != nil {
			t.Fatal(err)
		}
		if err := f(&b, spec(t, "amd64")); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a.Bytes(), b.Bytes()) {
			t.Errorf("%s not reproducible", name)
		}
	}
}

func TestTar(t *testing.T) {
	var buf bytes.Buffer
	if err := Tar(&buf, spec(t, "386")); err != nil {
		t.Fatal(err)
	}
	m := readTarGz(t, buf.Bytes())
	if m["usr/bin/possessio-sensor"] == nil || m["usr/share/possessio-sensor/postinstall.sh"] == nil {
		t.Fatalf("tar entries %v", m)
	}
}

func TestBadSpec(t *testing.T) {
	s := spec(t, "amd64")
	s.Files = append(s.Files, File{Dst: "relative/path", Mode: 0o644})
	if err := Deb(io.Discard, s); err == nil {
		t.Fatal("relative destination accepted")
	}
	s = spec(t, "amd64")
	s.Version = "0.1.0 rc"
	if err := RPM(io.Discard, s); err == nil {
		t.Fatal("version with a space accepted")
	}
}

// be32 lê 4 bytes big-endian como o int32 com sinal do rpm (complemento de dois), sem conversão fora da faixa.
func be32(b []byte) int32 {
	u := binary.BigEndian.Uint32(b)
	if u <= math.MaxInt32 {
		return int32(u)
	}
	w := ^u // u >= 2^31, então ^u <= MaxInt32 e o valor com sinal é -^u - 1
	if w > math.MaxInt32 {
		panic("be32: complemento fora da faixa")
	}
	return -int32(w) - 1
}
