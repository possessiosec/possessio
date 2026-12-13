// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// spool guarda mensagens já formatadas e redigidas enquanto o SIEM está fora (BK-T53): segmentos de registros com
// tamanho prefixado (4 bytes, big endian), arquivos 0600, teto total. Cheio, remove o segmento mais antigo e devolve
// quantos registros perdeu. Entrega pelo menos uma vez: um registro só sai do disco depois do Ack.
type spool struct {
	dir        string
	max        int64
	segMax     int64
	segs       []*spoolSeg // do mais antigo ao atual
	total      int64
	readOff    int64 // posição de leitura no segmento mais antigo
	readRecs   int   // registros já confirmados no mais antigo
	pending    []byte
	pendingLen int64
}

type spoolSeg struct {
	n     int
	path  string
	size  int64
	count int
}

func openSpool(dir string, max int64) (*spool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	segMax := max / 8
	if segMax < 4096 {
		segMax = 4096
	}
	if segMax > 1<<20 {
		segMax = 1 << 20
	}
	s := &spool{dir: dir, max: max, segMax: segMax}
	paths, _ := filepath.Glob(filepath.Join(dir, "spool-*.dat"))
	for _, p := range paths {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "spool-"), ".dat"))
		if err != nil {
			continue
		}
		size, count, err := scanSeg(p)
		if err != nil {
			_ = os.Remove(p) // registro corrompido: o segmento inteiro sai e conta como perda no próximo relatório
			continue
		}
		s.segs = append(s.segs, &spoolSeg{n, p, size, count})
		s.total += size
	}
	sort.Slice(s.segs, func(i, j int) bool { return s.segs[i].n < s.segs[j].n })
	return s, nil
}

func scanSeg(p string) (int64, int, error) {
	f, err := os.Open(filepath.Clean(p)) // p vem do glob spool-*.dat no diretório do spool
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = f.Close() }() // só leitura
	r := bufio.NewReader(f)
	var size int64
	count := 0
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err == io.EOF {
			return size, count, nil
		} else if err != nil {
			return 0, 0, err
		}
		l := binary.BigEndian.Uint32(hdr[:])
		if l == 0 || l > maxSpoolRecord {
			return 0, 0, errors.New("spool: bad record")
		}
		if _, err := io.CopyN(io.Discard, r, int64(l)); err != nil {
			return 0, 0, err
		}
		size += 4 + int64(l)
		count++
	}
}

func (s *spool) empty() bool {
	return len(s.segs) == 0 || (len(s.segs) == 1 && s.segs[0].count == s.readRecs)
}

func (s *spool) records() int {
	n := 0
	for _, g := range s.segs {
		n += g.count
	}
	return n - s.readRecs
}

// add grava um registro; devolve quantos registros antigos foram perdidos para caber.
// maxSpoolRecord é o maior registro do spool (o cabeçalho de 4 bytes guarda o tamanho).
const maxSpoolRecord = 1 << 20

// spoolHeader é o cabeçalho de um registro de n bytes: o tamanho em 4 bytes big-endian. ok é falso fora de
// 0 < n <= maxSpoolRecord, o mesmo intervalo que scanSeg aceita de volta; dentro dele a conversão para uint32 é exata.
func spoolHeader(n int) (hdr [4]byte, ok bool) {
	if n <= 0 || n > maxSpoolRecord {
		return hdr, false
	}
	binary.BigEndian.PutUint32(hdr[:], uint32(n))
	return hdr, true
}

func (s *spool) add(msg []byte) (int, error) {
	// registro maior que o que scanSeg aceita de volta derrubaria o segmento inteiro na próxima abertura: perde só ele
	hdr, ok := spoolHeader(len(msg))
	if !ok {
		return 1, nil
	}
	need := int64(4 + len(msg))
	if need > s.max {
		return 1, nil
	}
	lost := 0
	for s.total+need > s.max && len(s.segs) > 0 {
		old := s.segs[0]
		lost += old.count - s.readRecs
		_ = os.Remove(old.path)
		s.total -= old.size
		s.segs = s.segs[1:]
		s.readOff, s.readRecs = 0, 0
	}
	var cur *spoolSeg
	if len(s.segs) > 0 {
		cur = s.segs[len(s.segs)-1]
	}
	if cur == nil || cur.size+need > s.segMax {
		n := 1
		if cur != nil {
			n = cur.n + 1
		}
		cur = &spoolSeg{n: n, path: filepath.Join(s.dir, fmt.Sprintf("spool-%06d.dat", n))}
		s.segs = append(s.segs, cur)
	}
	f, err := os.OpenFile(cur.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return lost, err
	}
	_, err = f.Write(append(hdr[:], msg...))
	if cerr := f.Close(); err == nil {
		err = cerr // erro no fechamento de um arquivo escrito também é registro que pode não ter chegado ao disco
	}
	if err != nil {
		return lost, err
	}
	cur.size += need
	cur.count++
	s.total += need
	return lost, nil
}

// peek devolve o próximo registro sem tirá-lo.
func (s *spool) peek() ([]byte, error) {
	if s.pending != nil {
		return s.pending, nil
	}
	if s.empty() {
		return nil, io.EOF
	}
	old := s.segs[0]
	f, err := os.Open(old.path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // só leitura
	if _, err := f.Seek(s.readOff, io.SeekStart); err != nil {
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return nil, err
	}
	l := binary.BigEndian.Uint32(hdr[:])
	msg := make([]byte, l)
	if _, err := io.ReadFull(f, msg); err != nil {
		return nil, err
	}
	s.pending, s.pendingLen = msg, 4+int64(l)
	return msg, nil
}

// ack confirma o registro do peek.
func (s *spool) ack() {
	if s.pending == nil {
		return
	}
	s.readOff += s.pendingLen
	s.readRecs++
	s.pending = nil
	old := s.segs[0]
	if s.readRecs >= old.count && len(s.segs) > 1 {
		_ = os.Remove(old.path)
		s.total -= old.size
		s.segs = s.segs[1:]
		s.readOff, s.readRecs = 0, 0
	} else if s.readRecs >= old.count {
		_ = os.Remove(old.path)
		s.total -= old.size
		s.segs = nil
		s.readOff, s.readRecs = 0, 0
	}
}
