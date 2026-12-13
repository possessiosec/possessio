// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"sync"
)

// outFile is the -out destination: append only, 0600, fsync after each line
// (the volume lives on the host and the console reads it), rotated to FILE.1
// past max bytes, and reopened on SIGHUP for an external logrotate.
type outFile struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
	size int64
}

func openOut(path string, max int64) (*outFile, error) {
	o := &outFile{path: filepath.Clean(path), max: max}
	return o, o.open()
}

func (o *outFile) open() error {
	f, err := os.OpenFile(o.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close() // já falhou; o erro do Stat é o que importa
		return err
	}
	o.f, o.size = f, st.Size()
	return nil
}

// Write writes one JSON line, syncs it and rotates when the file is full.
func (o *outFile) Write(b []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.max > 0 && o.size > 0 && o.size+int64(len(b)) > o.max {
		if err := o.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := o.f.Write(b)
	o.size += int64(n)
	if err == nil {
		err = o.f.Sync()
	}
	return n, err
}

func (o *outFile) rotate() error {
	if err := o.f.Close(); err != nil {
		return err
	}
	if err := os.Rename(o.path, o.path+".1"); err != nil {
		return err
	}
	return o.open()
}

// Reopen closes the current file and opens the path again.
func (o *outFile) Reopen() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.f.Close(); err != nil {
		return err
	}
	return o.open()
}

// Close closes the file.
func (o *outFile) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.f.Close()
}
