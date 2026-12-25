// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/jsonstrict"
)

// tailWindow bounds what a start reads from the decision log: one line is far smaller.
const tailWindow = 64 << 10

// handoverMark names the file of a gate that never got the log (sharedLog.open). It has a chain of its own.
const handoverMark = ".handover-"

// resumeChain gives the link the gate continues the decision log from. Every start used to begin again at the
// configuration hash, so each restart (and each new configuration) showed as audit.chain_broken in the console
// and the SIEM. The gate now carries on from the last complete line of the file it appends to, or of the newest
// rotated file when the current one is empty (rotfile names it NAME.<UTC time>). The line must hold its own link
// (its hash over its body and prev): an edited or truncated tail is never adopted, the gate starts at genesis
// and the damage stays visible as a break. Nothing to read, or an error: genesis.
func resumeChain(path, genesis string) string {
	if h, ok := lastLink(path); ok {
		return h
	}
	rotated, _ := filepath.Glob(path + ".*") // only the operator's own path; a bad pattern gives nil
	rotated = slices.DeleteFunc(rotated, func(n string) bool { return strings.HasPrefix(n, path+handoverMark) })
	sort.Strings(rotated) // UTC timestamps sort in time order
	for i := len(rotated) - 1; i >= 0; i-- {
		if fi, err := os.Stat(rotated[i]); err != nil || fi.Size() == 0 {
			continue
		}
		if h, ok := lastLink(rotated[i]); ok {
			return h
		}
		break // the newest rotated file with content has a damaged tail: start over, visibly
	}
	return genesis
}

// lastLink reads the last complete line of path and returns its hash if the line verifies on its own.
func lastLink(path string) (string, bool) {
	f, err := os.Open(filepath.Clean(path)) // POSSESSIO_DECISION_LOG_FILE, do operador
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }() // só leitura: nada a perder no fechamento
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return "", false
	}
	off := fi.Size() - tailWindow
	if off < 0 {
		off = 0
	}
	b := make([]byte, fi.Size()-off)
	if _, err := f.ReadAt(b, off); err != nil && err != io.EOF {
		return "", false
	}
	// A partial last line (a crash in the middle of a write) is dropped; so is the first line of a partial window.
	end := bytes.LastIndexByte(b, '\n')
	if end < 0 {
		return "", false
	}
	b = b[:end]
	line := b[bytes.LastIndexByte(b, '\n')+1:]
	if off > 0 && len(line) == len(b) {
		return "", false
	}
	m, err := jsonstrict.ParseObject(string(line))
	if err != nil {
		return "", false
	}
	prev, ok1 := m["prev"].(string)
	hash, ok2 := m["hash"].(string)
	if !ok1 || !ok2 || hash == "" || audit.VerifyChain(prev, []string{string(line)}) != 0 {
		return "", false
	}
	return hash, true
}
