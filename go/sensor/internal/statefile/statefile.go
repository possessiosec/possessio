// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package statefile reads and writes the small files of a daemon's state
// directory and its root-owned configuration, the way the sensor's agent
// does: bounded reads, atomic writes with mode 0600, appends to the local
// audit log. Paths come from the local configuration that root owns; callers
// join file names to the state directory with filepath.Base.
package statefile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"possessio/sensor/internal/strictjson"
)

// ReadCapped reads at most max bytes; a larger file is refused unread.
func ReadCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) // configuração do root ou arquivo do diretório de estado
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // só leitura
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return b, nil
}

// ReadJSON decodes a state file written by WriteJSON.
func ReadJSON(path string, v interface{}) error {
	b, err := ReadCapped(path, 64<<20)
	if err != nil {
		return err
	}
	return strictjson.Lenient(b, v)
}

// Write replaces path atomically with mode 0600.
func Write(path string, b []byte) error {
	p := filepath.Clean(path)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		_ = os.Remove(tmp) // limpeza; o erro que importa é o da escrita
		return err
	}
	return os.Rename(tmp, p)
}

// WriteJSON encodes v and writes it atomically.
func WriteJSON(path string, v interface{}) error {
	b, err := strictjson.Marshal(v)
	if err != nil {
		return err
	}
	return Write(path, b)
}

// Append adds one line to a 0600 file, creating it.
func Append(path string, line []byte) error {
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) // trilha local de auditoria
	if err != nil {
		return err
	}
	_, werr := f.Write(append(line, '\n'))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// Exists reports whether path exists.
func Exists(path string) bool {
	_, err := os.Stat(filepath.Clean(path))
	return err == nil
}

// Remove deletes path; a missing file is not an error.
func Remove(path string) error {
	if err := os.Remove(filepath.Clean(path)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
