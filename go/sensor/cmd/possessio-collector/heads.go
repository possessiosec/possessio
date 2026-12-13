// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"possessio/sensor/internal/collector"
)

// loadHeads reads the -chain-state file; a missing file is a first start.
func loadHeads(path string) (map[string]collector.Head, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]collector.Head{}, nil
	}
	if err != nil {
		return nil, err
	}
	var h map[string]collector.Head
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return h, nil
}

// saveHeads writes the heads atomically, 0600.
func saveHeads(path string, h map[string]collector.Head) error { return saveJSON(path, h) }

// saveKeys rewrites the -keys file atomically, 0600, with an enrolled key added.
func saveKeys(path string, m map[string]string) error { return saveJSON(path, m) }

func saveJSON(path string, v interface{}) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	p := filepath.Clean(path)
	tmp := filepath.Clean(p + ".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp) // o arquivo anterior continua valendo
		return err
	}
	return os.Rename(tmp, p)
}

// persistSink saves the chain heads after every accepted envelope, so a
// restarted collector continues the sensors' chains instead of refusing them
// as a gap.
type persistSink struct {
	collector.Sink
	v    *collector.Verifier
	path string
	errw io.Writer
}

func (p *persistSink) Accepted(r collector.Result) {
	p.Sink.Accepted(r)
	if err := saveHeads(p.path, p.v.Heads()); err != nil {
		_, _ = fmt.Fprintln(p.errw, "chain-state:", err) // sem para onde relatar uma falha da saída de erro
	}
}
