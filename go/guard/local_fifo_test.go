// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package guard

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// pipe turns name in dir into a named pipe that serves one reader, with what
// write writes; an error of the write (the reader went away) ends it. A second
// opening finds no writer and blocks: the read is not finished then, and
// readLocalWithin fails. This is how the tests see that a file is opened once.
func pipe(t *testing.T, dir, name string, write func(w *os.File)) {
	t.Helper()
	p := filepath.Clean(filepath.Join(dir, name)) // a folder of t.TempDir and a name of the package
	_ = os.Remove(p)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	var done atomic.Bool
	go func() {
		w, err := os.OpenFile(p, os.O_WRONLY, 0) // blocks until a reader opens it
		if err != nil {
			return
		}
		if !done.Load() {
			write(w)
		}
		_ = w.Close()
	}()
	t.Cleanup(func() {
		done.Store(true)
		if r, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil { // frees a writer still waiting for a reader
			time.Sleep(20 * time.Millisecond)
			_ = r.Close()
		}
	})
}

// fifo is a pipe that serves the bytes b once.
func fifo(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	pipe(t, dir, name, func(w *os.File) { _, _ = w.Write(b) })
}

func readLocalWithin(t *testing.T, dir string, d time.Duration) (*LocalFile, error) {
	t.Helper()
	type res struct {
		f   *LocalFile
		err error
	}
	ch := make(chan res, 1)
	go func() { f, err := ReadLocal(dir); ch <- res{f, err} }()
	select {
	case r := <-ch:
		return r.f, r.err
	case <-time.After(d):
		t.Fatal("ReadLocal did not return: it reads without a size cap or opens a file twice")
		return nil, nil
	}
}

// Point 1 of the review: the read has a cap. A contracts file that never ends
// is cut at the cap and refused, without waiting for its end and without being
// parsed.
func TestLocalFileReadIsCapped(t *testing.T) {
	dir := signedDir(t, testKeys.alice, localFile(t, Monitor).Bytes())
	chunk := bytes.Repeat([]byte(" "), 64<<10)
	pipe(t, dir, LocalContracts, func(w *os.File) { // a file that never ends, until the reader goes away
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	f, err := readLocalWithin(t, dir, 20*time.Second)
	if f != nil || !errors.Is(err, ErrLocalInvalid) {
		t.Fatal(f, err)
	}
}

// Point 2 of the review (ST-1260, ST-1265): each file is opened once and the
// signature is checked on the bytes that were read, which are the bytes that
// are parsed. A file opened again after the check would get other bytes here.
func TestLocalFileIsReadOnceAndTheReadBytesAreTheVerifiedOnes(t *testing.T) {
	signed := localFile(t, Monitor).Bytes()
	dir := signedDir(t, testKeys.alice, signed)
	fifo(t, dir, LocalContracts, signed) // served once: a second opening blocks
	f, err := readLocalWithin(t, dir, 10*time.Second)
	if err != nil || f.Digest != sha256Hex(signed) || f.App("orders").Mode != Monitor {
		t.Fatal(f, err)
	}

	// The file swapped between the reads of the content and of the signature:
	// the old content with the new signature, and the reverse. Neither is used.
	newer := localFile(t, Enforce)
	newer.Sequence = 2
	next := newer.Bytes()
	for name, c := range map[string]struct{ content, sigOf []byte }{
		"old content, new signature": {signed, next},
		"new content, old signature": {next, signed},
	} {
		d := signedDir(t, testKeys.alice, c.content)
		sig := detached(t, testKeys.alice, c.sigOf)
		fifo(t, d, LocalSignature, sig)
		if f, err := readLocalWithin(t, d, 10*time.Second); f != nil || !errors.Is(err, ErrLocalSignature) {
			t.Errorf("%s: %v %v", name, f, err)
		}
	}
}
