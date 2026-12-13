// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package heal

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// DirStore keeps the good copy in a root-owned directory (mode 0700) of the
// heal state, one file per SHA-256 (BK-N220). Content is addressed by its
// hash, so a copy changed on disk is never restored: the write that uses it
// verifies the hash (BK-N237).
type DirStore struct{ Dir string }

func validSHA(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

func (s DirStore) path(sha string) (string, error) {
	if !validSHA(sha) {
		return "", errors.New("heal: store: not a sha256")
	}
	return filepath.Join(s.Dir, sha), nil
}

// Has reports whether a copy with that hash is kept.
func (s DirStore) Has(sha string) bool {
	p, err := s.path(sha)
	if err != nil {
		return false
	}
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

// Put stores content under its hash; content that does not match is refused.
func (s DirStore) Put(sha string, content []byte) error {
	p, err := s.path(sha)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(content)
	if hex.EncodeToString(sum[:]) != sha {
		return errors.New("heal: store: content does not match its hash")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		_ = os.Remove(tmp) // limpeza; o erro que importa é o da escrita
		return err
	}
	return os.Rename(tmp, p)
}

// Open returns the copy for reading.
func (s DirStore) Open(sha string) (io.ReadCloser, error) {
	p, err := s.path(sha)
	if err != nil {
		return nil, err
	}
	return os.Open(filepath.Clean(p)) // arquivo do diretório de estado, nome = sha256 validado
}
