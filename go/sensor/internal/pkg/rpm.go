// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pkg

import (
	"bytes"
	// SHA-1 aqui não protege nada: é o RPMSIGTAG_SHA1 (269), o único digest do header que o rpm < 4.14
	// (EL6, EL7, Amazon Linux 2) confere; a tag 273 (SHA-256) só vale do 4.14 em diante. A integridade vem do
	// SHA-256 e da assinatura cosign. RPMSIGTAG_MD5 (1004) não é gravado: decisão do mantenedor em 2026-11-29.
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"sort"
)

// rpm header data types.
const (
	rpmInt16       = 3
	rpmInt32       = 4
	rpmString      = 6
	rpmBin         = 7
	rpmStringArray = 8
	rpmI18N        = 9
)

// rpmNone é o -1 de 32 bits do rpm (todos os bits ligados), como em RPMTAG_FILEVERIFYFLAGS.
const rpmNone = math.MaxUint32

type rpmEntry struct {
	tag, typ uint32
	count    uint32
	data     []byte
}

// rpmHdr guarda o primeiro valor fora da faixa de um campo de 32 bits; bytes devolve esse erro.
type rpmHdr struct {
	entries []rpmEntry
	err     error
}

var errRPMRange = errors.New("pkg: valor fora da faixa de um campo do rpm")

// u32 converte um tamanho, contagem ou deslocamento para um campo de 32 bits sem sinal.
func (h *rpmHdr) u32(v int64) uint32 {
	if v < 0 || v > math.MaxUint32 {
		h.fail(v)
		return 0
	}
	return uint32(v)
}

// i32 converte um valor que o rpm lê como int32 com sinal (datas, tamanhos): só [0, MaxInt32].
func (h *rpmHdr) i32(v int64) uint32 {
	if v < 0 || v > math.MaxInt32 {
		h.fail(v)
		return 0
	}
	return uint32(v)
}

func (h *rpmHdr) fail(v int64) {
	if h.err == nil {
		h.err = fmt.Errorf("%w: %d", errRPMRange, v)
	}
}

func (h *rpmHdr) add(tag, typ uint32, count int, data []byte) {
	h.entries = append(h.entries, rpmEntry{tag, typ, h.u32(int64(count)), data})
}

func (h *rpmHdr) str(tag uint32, s string)  { h.add(tag, rpmString, 1, append([]byte(s), 0)) }
func (h *rpmHdr) i18n(tag uint32, s string) { h.add(tag, rpmI18N, 1, append([]byte(s), 0)) }

func (h *rpmHdr) strs(tag uint32, ss []string) {
	var b []byte
	for _, s := range ss {
		b = append(append(b, s...), 0)
	}
	h.add(tag, rpmStringArray, len(ss), b)
}

func (h *rpmHdr) int32s(tag uint32, vs []uint32) {
	b := make([]byte, 4*len(vs))
	for i, v := range vs {
		binary.BigEndian.PutUint32(b[4*i:], v)
	}
	h.add(tag, rpmInt32, len(vs), b)
}

func (h *rpmHdr) int16s(tag uint32, vs []uint16) {
	b := make([]byte, 2*len(vs))
	for i, v := range vs {
		binary.BigEndian.PutUint16(b[2*i:], v)
	}
	h.add(tag, rpmInt16, len(vs), b)
}

// mode16 devolve os bits de permissão de m: o rpm e o cpio só guardam 0..07777 junto do tipo do arquivo.
func mode16(m int64) (uint16, error) {
	if m < 0 || m > 0o7777 {
		return 0, fmt.Errorf("pkg: modo %o fora de 0..07777", m)
	}
	return uint16(m), nil
}

func align(typ uint32) int {
	switch typ {
	case rpmInt16:
		return 2
	case rpmInt32:
		return 4
	}
	return 1
}

// bytes encodes the header with its immutable region (tag 62 for the
// signature, 63 for the main header) first and the other entries sorted by
// tag, data laid out in index order as rpm's header check expects.
func (h *rpmHdr) bytes(region uint32) ([]byte, error) {
	es := append([]rpmEntry(nil), h.entries...)
	sort.Slice(es, func(i, j int) bool { return es[i].tag < es[j].tag })
	n := len(es) + 1
	var store bytes.Buffer
	index := make([]byte, 16*n)
	for i, e := range es {
		for store.Len()%align(e.typ) != 0 {
			store.WriteByte(0)
		}
		put := index[16*(i+1):]
		binary.BigEndian.PutUint32(put, e.tag)
		binary.BigEndian.PutUint32(put[4:], e.typ)
		binary.BigEndian.PutUint32(put[8:], h.i32(int64(store.Len())))
		binary.BigEndian.PutUint32(put[12:], e.count)
		store.Write(e.data)
	}
	// Region trailer: an index entry whose offset is minus the index size
	// (two's complement of 16*n, which is what -x gives for an unsigned x).
	trailerOff := h.i32(int64(store.Len()))
	var tr [16]byte
	binary.BigEndian.PutUint32(tr[:], region)
	binary.BigEndian.PutUint32(tr[4:], rpmBin)
	binary.BigEndian.PutUint32(tr[8:], -h.i32(16*int64(n)))
	binary.BigEndian.PutUint32(tr[12:], 16)
	store.Write(tr[:])
	binary.BigEndian.PutUint32(index, region)
	binary.BigEndian.PutUint32(index[4:], rpmBin)
	binary.BigEndian.PutUint32(index[8:], trailerOff)
	binary.BigEndian.PutUint32(index[12:], 16)

	var out bytes.Buffer
	out.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
	var nb [8]byte
	binary.BigEndian.PutUint32(nb[:], h.i32(int64(n)))
	binary.BigEndian.PutUint32(nb[4:], h.i32(int64(store.Len())))
	out.Write(nb[:])
	out.Write(index)
	out.Write(store.Bytes())
	if h.err != nil {
		return nil, h.err
	}
	return out.Bytes(), nil
}

// cpio "newc" archive, names prefixed with "." (PayloadFilesHavePrefix).
func cpioNewc(files []File, mtime int64) ([]byte, int64, error) {
	var b bytes.Buffer
	var size int64
	pad := func() {
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	write := func(ino int, mode uint32, name string, body []byte) {
		fmt.Fprintf(&b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			ino, mode, 0, 0, 1, mtime, len(body), 0, 0, 0, 0, len(name)+1, 0)
		b.WriteString(name)
		b.WriteByte(0)
		pad()
		b.Write(body)
		pad()
	}
	for i, f := range files {
		perm, err := mode16(f.Mode)
		if err != nil {
			return nil, 0, err
		}
		mode := uint32(perm) | 0o100000
		if f.Dir {
			mode = uint32(perm) | 0o040000
		}
		write(i+1, mode, "."+f.Dst, f.Body)
	}
	write(0, 0, "TRAILER!!!", nil)
	size = int64(b.Len())
	return b.Bytes(), size, nil
}

// RPM writes a binary rpm (v3 lead, signature and header with immutable
// regions, gzip cpio payload) that rpm 4.8 (EL6) to current rpm install.
// It is unsigned; the release is signed with cosign (S-0012).
func RPM(w io.Writer, s Spec) error {
	a, err := s.check()
	if err != nil {
		return err
	}
	files := s.entries(false) // rpm does not own /usr, /etc and the like
	mtime := s.Time.Unix()
	payload, payloadSize, err := cpioNewc(files, mtime)
	if err != nil {
		return err
	}
	compressed, err := gzBytes(payload, s.Time)
	if err != nil {
		return err
	}
	pd := sha256.Sum256(compressed)

	h := &rpmHdr{}
	h.strs(100, []string{"C"})
	h.str(1000, s.Name)
	h.str(1001, s.Version)
	h.str(1002, s.Release)
	h.i18n(1004, s.Summary)
	h.i18n(1005, s.Description)
	mtime32 := h.i32(mtime) // o rpm guarda a data como int32: até 2038, como o próprio rpm
	h.int32s(1006, []uint32{mtime32})
	h.str(1007, "possessio-pkg")
	h.int32s(1009, []uint32{h.i32(s.size())})
	h.str(1014, s.License)
	h.i18n(1016, "Applications/System")
	h.str(1020, s.URL)
	h.str(1021, "linux")
	h.str(1022, a.RPM)
	if s.PostInstall != "" {
		h.str(1024, s.PostInstall)
		h.str(1086, "/bin/sh")
	}
	if s.PreRemove != "" {
		h.str(1025, s.PreRemove)
		h.str(1087, "/bin/sh")
	}
	var (
		sizes, mtimes, flags, devs, inodes, verify, dirIdx []uint32
		modes, rdevs                                       []uint16
		digests, links, users, groups, langs, bases        []string
		dirs                                               []string
	)
	dirPos := map[string]uint32{}
	for i, f := range files {
		perm, err := mode16(f.Mode)
		if err != nil {
			return err
		}
		mode := perm | 0o100000
		size, dg := h.i32(int64(len(f.Body))), ""
		if f.Dir {
			mode, size = perm|0o040000, 4096
		} else {
			d := sha256.Sum256(f.Body)
			dg = hex.EncodeToString(d[:])
		}
		fl := uint32(0)
		if f.Config {
			fl = 1 | 16 // %config(noreplace)
		}
		dir, base := path.Dir(f.Dst)+"/", path.Base(f.Dst)
		p, ok := dirPos[dir]
		if !ok {
			p = h.i32(int64(len(dirs)))
			dirPos[dir] = p
			dirs = append(dirs, dir)
		}
		sizes, mtimes, modes, rdevs = append(sizes, size), append(mtimes, mtime32), append(modes, mode), append(rdevs, 0)
		digests, links, flags = append(digests, dg), append(links, ""), append(flags, fl)
		users, groups, langs = append(users, "root"), append(groups, "root"), append(langs, "")
		devs, inodes, verify = append(devs, 1), append(inodes, h.i32(int64(i)+1)), append(verify, rpmNone)
		dirIdx, bases = append(dirIdx, p), append(bases, base)
	}
	h.int32s(1028, sizes)
	h.int16s(1030, modes)
	h.int16s(1033, rdevs)
	h.int32s(1034, mtimes)
	h.strs(1035, digests)
	h.strs(1036, links)
	h.int32s(1037, flags)
	h.strs(1039, users)
	h.strs(1040, groups)
	h.str(1044, fmt.Sprintf("%s-%s-%s.src.rpm", s.Name, s.Version, s.Release))
	h.int32s(1045, verify)
	h.strs(1047, []string{s.Name})
	const lessEq, rpmlib = 2 | 8, 1 << 24
	h.int32s(1048, []uint32{lessEq | rpmlib, lessEq | rpmlib, lessEq | rpmlib})
	h.strs(1049, []string{"rpmlib(CompressedFileNames)", "rpmlib(FileDigests)", "rpmlib(PayloadFilesHavePrefix)"})
	h.strs(1050, []string{"3.0.4-1", "4.6.0-1", "4.0-1"})
	h.str(1064, "4.8.0")
	h.int32s(1095, devs)
	h.int32s(1096, inodes)
	h.strs(1097, langs)
	h.int32s(1112, []uint32{8})
	h.strs(1113, []string{s.Version + "-" + s.Release})
	h.int32s(1116, dirIdx)
	h.strs(1117, bases)
	h.strs(1118, dirs)
	h.str(1124, "cpio")
	h.str(1125, "gzip")
	h.str(1126, "9")
	h.int32s(5011, []uint32{8})
	h.strs(5092, []string{hex.EncodeToString(pd[:])})
	h.int32s(5093, []uint32{8})
	header, err := h.bytes(63)
	if err != nil {
		return err
	}

	// RPMSIGTAG_SHA1 (header) para o rpm < 4.14; não é controle de segurança, ver o comentário dos imports.
	h1 := sha1.Sum(header)
	h256 := sha256.Sum256(header)
	sig := &rpmHdr{}
	sig.str(269, hex.EncodeToString(h1[:]))
	sig.str(273, hex.EncodeToString(h256[:]))
	sig.int32s(1000, []uint32{sig.i32(int64(len(header)) + int64(len(compressed)))})
	sig.int32s(1007, []uint32{sig.i32(payloadSize)})
	sigBytes, err := sig.bytes(62)
	if err != nil {
		return err
	}

	lead := make([]byte, 96)
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0})
	binary.BigEndian.PutUint16(lead[6:], 0) // binary package
	binary.BigEndian.PutUint16(lead[8:], 1)
	nvr := s.Name + "-" + s.Version + "-" + s.Release
	if len(nvr) > 65 {
		nvr = nvr[:65]
	}
	copy(lead[10:76], nvr)
	binary.BigEndian.PutUint16(lead[76:], 1) // linux
	binary.BigEndian.PutUint16(lead[78:], 5) // header-style signature
	for _, part := range [][]byte{lead, sigBytes, make([]byte, (8-len(sigBytes)%8)%8), header, compressed} {
		if _, err := w.Write(part); err != nil {
			return err
		}
	}
	return nil
}
