// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// FileStore é o cadastro de nó único gravado em arquivo: o MemoryStore com um retrato JSON depois de cada escrita
// (arquivo temporário, fsync e rename, modo 0600). Serve à implantação de uma réplica do gate; com várias réplicas
// o cadastro é o compartilhado (reonboard.md §12 item 1). O arquivo só guarda o que o cadastro já guarda: hash da
// credencial, pseudônimo da conta, chave pública e estados; nunca login, e-mail ou senha (BK-O81).
type FileStore struct {
	*MemoryStore
	path string
	wmu  sync.Mutex
}

type fileSnapshot struct {
	Version int                `json:"version"`
	Creds   []CredentialRecord `json:"credentials"`
	Edges   []Edge             `json:"edges"`
	Reviews []ReviewItem       `json:"reviews"`
	Devices []DeviceLink       `json:"devices"`
}

const fileStoreVersion = 1

// ErrStoreFile recusa um arquivo de cadastro ilegível ou de outra versão.
var ErrStoreFile = errors.New("reonboard: arquivo do cadastro ilegível ou de outra versão")

// OpenFileStore abre (ou cria, na primeira escrita) o cadastro no arquivo; o diretório precisa existir.
func OpenFileStore(path string) (*FileStore, error) {
	path = filepath.Clean(path)
	fs := &FileStore{MemoryStore: NewMemoryStore(), path: path}
	raw, err := os.ReadFile(path) // caminho do operador
	if errors.Is(err, os.ErrNotExist) {
		return fs, nil
	}
	if err != nil {
		return nil, err
	}
	var snap fileSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil || snap.Version != fileStoreVersion {
		return nil, ErrStoreFile
	}
	m := fs.MemoryStore
	for _, c := range snap.Creds {
		c.Key.ID = nil
		m.creds[c.Hash] = c
	}
	for _, e := range snap.Edges {
		m.edges[e.Cred+"|"+e.Acct] = e
	}
	for _, r := range snap.Reviews {
		m.reviews[r.ID] = r
	}
	for _, l := range snap.Devices {
		_ = m.PutDeviceLink(l)
	}
	return fs, nil
}

func (s *FileStore) snapshot() fileSnapshot {
	m := s.MemoryStore
	m.mu.Lock()
	defer m.mu.Unlock()
	snap := fileSnapshot{Version: fileStoreVersion}
	for _, c := range m.creds {
		snap.Creds = append(snap.Creds, c)
	}
	for _, e := range m.edges {
		snap.Edges = append(snap.Edges, e)
	}
	for _, r := range m.reviews {
		snap.Reviews = append(snap.Reviews, r)
	}
	for _, l := range m.devices {
		snap.Devices = append(snap.Devices, l)
	}
	sort.Slice(snap.Creds, func(i, j int) bool { return snap.Creds[i].Hash < snap.Creds[j].Hash })
	sort.Slice(snap.Edges, func(i, j int) bool {
		return snap.Edges[i].Cred+snap.Edges[i].Acct < snap.Edges[j].Cred+snap.Edges[j].Acct
	})
	sort.Slice(snap.Reviews, func(i, j int) bool { return snap.Reviews[i].ID < snap.Reviews[j].ID })
	sort.Slice(snap.Devices, func(i, j int) bool {
		a, b := snap.Devices[i], snap.Devices[j]
		return a.Device+a.Cred+a.Acct < b.Device+b.Cred+b.Acct
	})
	return snap
}

// persist grava o retrato inteiro; uma falha volta como erro da escrita (o motor responde registry_unavailable).
func (s *FileStore) persist() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	raw, err := json.Marshal(s.snapshot())
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".reonboard-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path)
}

// PutCredential implementa Store.
func (s *FileStore) PutCredential(c CredentialRecord) error {
	_ = s.MemoryStore.PutCredential(c)
	return s.persist()
}

// DeleteCredential implementa Store.
func (s *FileStore) DeleteCredential(h string) error {
	_ = s.MemoryStore.DeleteCredential(h)
	return s.persist()
}

// PutEdge implementa Store.
func (s *FileStore) PutEdge(e Edge) error {
	_ = s.MemoryStore.PutEdge(e)
	return s.persist()
}

// PutDeviceLink implementa Store.
func (s *FileStore) PutDeviceLink(l DeviceLink) error {
	_ = s.MemoryStore.PutDeviceLink(l)
	return s.persist()
}

// PutReview implementa Store.
func (s *FileStore) PutReview(r ReviewItem) error {
	_ = s.MemoryStore.PutReview(r)
	return s.persist()
}

// TakeReview implementa Store.
func (s *FileStore) TakeReview(id string) (ReviewItem, bool, error) {
	r, ok, _ := s.MemoryStore.TakeReview(id)
	if !ok {
		return r, ok, nil
	}
	return r, ok, s.persist()
}

// PurgeEdges implementa Store.
func (s *FileStore) PurgeEdges(before time.Time) (int, error) {
	n, _ := s.MemoryStore.PurgeEdges(before)
	return n, s.persist()
}
