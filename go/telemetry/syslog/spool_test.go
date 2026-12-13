// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// O cabeçalho é o tamanho em 4 bytes big-endian, só para 0 < n <= maxSpoolRecord.
func TestSpoolHeaderBounds(t *testing.T) {
	for _, n := range []int{-1, 0, maxSpoolRecord + 1, 1 << 40} {
		if _, ok := spoolHeader(n); ok {
			t.Fatalf("cabeçalho para %d", n)
		}
	}
	for _, n := range []int{1, 255, 256, maxSpoolRecord} {
		hdr, ok := spoolHeader(n)
		if !ok || int64(binary.BigEndian.Uint32(hdr[:])) != int64(n) {
			t.Fatalf("%d: %x %v", n, hdr, ok)
		}
	}
	if hdr, _ := spoolHeader(maxSpoolRecord); hdr != [4]byte{0x00, 0x10, 0x00, 0x00} {
		t.Fatalf("1 MiB: %x", hdr)
	}
}

// add recusa (e conta como perdido) o vazio e o maior que maxSpoolRecord sem tocar no disco; o do limite exato
// grava com o cabeçalho certo, volta por peek e sobrevive à reabertura (scanSeg aceita o que add grava).
func TestSpoolRecordLimitAndHeader(t *testing.T) {
	dir := t.TempDir()
	s, err := openSpool(dir, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range [][]byte{nil, make([]byte, maxSpoolRecord+1)} {
		if lost, err := s.add(msg); lost != 1 || err != nil {
			t.Fatalf("registro de %d bytes: perdidos %d, %v", len(msg), lost, err)
		}
	}
	if !s.empty() {
		t.Fatal("registro fora do limite entrou no spool")
	}
	big := bytes.Repeat([]byte{'x'}, maxSpoolRecord)
	for _, msg := range [][]byte{[]byte("abc"), big} {
		if lost, err := s.add(msg); lost != 0 || err != nil {
			t.Fatalf("registro de %d bytes: perdidos %d, %v", len(msg), lost, err)
		}
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "spool-*.dat"))
	var disk []byte
	for _, p := range segs {
		disk = append(disk, readUnder(t, dir, filepath.Base(p))...)
	}
	want := append([]byte{0, 0, 0, 3, 'a', 'b', 'c', 0x00, 0x10, 0x00, 0x00}, big...)
	if !bytes.Equal(disk, want) {
		t.Fatalf("bytes do spool: %d, esperado %d (início %x)", len(disk), len(want), disk[:min(len(disk), 12)])
	}
	r, err := openSpool(dir, 8<<20)
	if err != nil || r.records() != 2 {
		t.Fatalf("reabertura: %v %d", err, r.records())
	}
	for _, msg := range [][]byte{[]byte("abc"), big} {
		got, err := r.peek()
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("peek: %d bytes, %v", len(got), err)
		}
		r.ack()
	}
	if !r.empty() {
		t.Fatal("sobrou registro")
	}
}

// readUnder lê name pela raiz de dir (os.Root): a leitura do teste fica presa ao diretório temporário dele.
func readUnder(t *testing.T, dir, name string) []byte {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	b, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
