// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Follower reads the event log incrementally, across the rotation of the Sink (<file> renamed to <file>.1). The
// first call reads <file>.1 and then <file>; later calls read only what was appended. A line still being written
// is left for the next call.
type Follower struct {
	Path string

	started bool
	info    os.FileInfo
	off     int64
}

// MaxEventLine is the longest line the follower accepts; longer lines are skipped.
const MaxEventLine = 4 << 20

// Next calls fn for every complete new event.
func (f *Follower) Next(fn func(Event)) error {
	path := filepath.Clean(f.Path)
	if !f.started {
		f.started = true
		if _, err := readFrom(path+".1", 0, fn); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if f.info != nil && !os.SameFile(f.info, info) {
		// Rotated: the file we were reading is now <file>.1; finish it, then start the new one.
		if old, err := os.Stat(path + ".1"); err == nil && os.SameFile(old, f.info) {
			if _, err := readFrom(path+".1", f.off, fn); err != nil {
				return err
			}
		}
		f.off = 0
	} else if info.Size() < f.off {
		f.off = 0 // truncated
	}
	f.info = info
	n, err := readFrom(path, f.off, fn)
	f.off = n
	return err
}

// readFrom reads complete lines from off and returns the offset just after the last complete line.
func readFrom(path string, off int64, fn func(Event)) (int64, error) {
	fh, err := os.Open(filepath.Clean(path)) // log do próprio serviço, caminho do operador (flag)
	if err != nil {
		return off, err
	}
	defer func() { _ = fh.Close() }()
	if _, err := fh.Seek(off, io.SeekStart); err != nil {
		return off, err
	}
	r := bufio.NewReaderSize(fh, 64<<10)
	var line []byte
	skipping := false
	for {
		chunk, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !skipping {
				line = append(line, chunk...)
				if len(line) > MaxEventLine {
					line, skipping = nil, true
				}
			}
			off += int64(len(chunk))
			continue
		}
		if err != nil { // EOF: a partial line stays for the next call
			if err == io.EOF {
				return off - int64(len(line)), nil
			}
			return off, err
		}
		off += int64(len(chunk))
		if !skipping {
			line = append(line, chunk...)
			if e, err := DecodeEvent(line); err == nil {
				fn(e)
			}
		}
		line, skipping = line[:0], false
	}
}
