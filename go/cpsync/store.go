// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"bufio"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// Store guarda o último bundle válido em dir/bundle.json com escrita atômica: arquivo temporário no mesmo
// diretório, fsync, rename e fsync do diretório. Uma queda no meio deixa o bundle anterior inteiro.
type Store struct{ dir string }

// NewStore usa dir (criado com 0700 se faltar).
func NewStore(dir string) *Store { return &Store{dir: dir} }

// Load devolve o bundle gravado; os.ErrNotExist quando não há.
func (s *Store) Load() ([]byte, error) { return s.load("bundle.json") }

// LoadAnchor devolve a âncora (último bundle aplicado com as duas assinaturas); os.ErrNotExist quando não há.
func (s *Store) LoadAnchor() ([]byte, error) { return s.load("anchor.json") }

// Save grava raw no lugar do anterior.
func (s *Store) Save(raw []byte) error { return s.save("bundle.json", raw) }

// SaveAnchor grava a âncora.
func (s *Store) SaveAnchor(raw []byte) error { return s.save("anchor.json", raw) }

func (s *Store) load(name string) ([]byte, error) {
	// a leitura fica presa a s.dir: name não sai do diretório nem por link (os.Root)
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, err
	}
	b, err := root.ReadFile(name)
	if cerr := root.Close(); err == nil && cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBundleBytes {
		return nil, errMalformed
	}
	return b, nil
}

func (s *Store) save(name string, raw []byte) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".bundle-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		return err
	}
	ok = true
	// O rename só é durável com o fsync do diretório; sem ele, quem chamou não pode dar o estado por gravado.
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// ChangeEntry é uma mudança de bundle aplicada (BK-R15).
type ChangeEntry struct {
	At          time.Time
	Version     int64
	PrevVersion int64
	Digest      string
	Diff        string
	Loosening   bool
	Loosened    []string
	Signers     []Signer
}

// ChangeLog é o registro local das mudanças aplicadas: uma linha JSON por mudança, encadeada por hash como o log
// de decisão (apagar ou trocar uma linha quebra a cadeia, VerifyChangeLog).
type ChangeLog struct {
	mu   sync.Mutex
	f    *os.File
	prev string
}

// OpenChangeLog abre (ou cria, 0600) o registro e continua a cadeia da última linha.
func OpenChangeLog(path string) (*ChangeLog, error) {
	path = filepath.Clean(path) // caminho do registro na configuração do sync (operador)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	prev := "possessio-cpsync"
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			if h := lineHash(sc.Text()); h != "" {
				prev = h
			}
		}
		_ = f.Close()
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &ChangeLog{f: f, prev: prev}, nil
}

func lineHash(ln string) string {
	k := strings.LastIndex(ln, `,"hash":"`)
	if k < 0 || !strings.HasSuffix(ln, `"}`) {
		return ""
	}
	return ln[k+len(`,"hash":"`) : len(ln)-2]
}

func chainHash(prev, body string) string {
	s := sha256.Sum256([]byte(prev + "\n" + body))
	return b64u.EncodeToString(s[:])
}

func jq(s string) string {
	var b strings.Builder
	quote(&b, s)
	return b.String()
}

// Append grava a mudança com fsync.
func (c *ChangeLog) Append(e ChangeEntry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	b.WriteString(`{"v":1,"ts":` + jq(e.At.UTC().Format(time.RFC3339Nano)))
	b.WriteString(`,"version":` + itoa(e.Version) + `,"prev_version":` + itoa(e.PrevVersion))
	b.WriteString(`,"digest":` + jq(e.Digest) + `,"diff":` + jq(e.Diff))
	b.WriteString(`,"loosening":` + strconv.FormatBool(e.Loosening) + `,"loosened":[`)
	for i, l := range e.Loosened {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(jq(l))
	}
	b.WriteString(`],"signers":[`)
	for i, s := range e.Signers {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"role":` + jq(s.Role) + `,"kid":` + jq(s.Kid) + `,"delegated":` + strconv.FormatBool(s.Delegated) + `}`)
	}
	b.WriteString(`],"prev":` + jq(c.prev))
	body := b.String()
	h := chainHash(c.prev, body)
	if _, err := c.f.WriteString(body + `,"hash":` + jq(h) + "}\n"); err != nil {
		return err
	}
	c.prev = h
	return c.f.Sync()
}

// HasEntries diz se o registro já tinha ou recebeu alguma mudança.
func (c *ChangeLog) HasEntries() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.prev != "possessio-cpsync"
}

// Close fecha o arquivo.
func (c *ChangeLog) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return nil
	}
	err := c.f.Close()
	c.f = nil
	return err
}

// VerifyChangeLog confere as linhas do registro; devolve a primeira quebrada (1 = primeira) ou 0.
func VerifyChangeLog(lines []string) int {
	prev := "possessio-cpsync"
	for i, ln := range lines {
		h := lineHash(ln)
		if h == "" {
			return i + 1
		}
		body := ln[:len(ln)-len(`,"hash":"`)-len(h)-2]
		if !strings.HasSuffix(body, `"prev":`+jq(prev)) || chainHash(prev, body) != h {
			return i + 1
		}
		prev = h
	}
	return 0
}

func signersText(ss []Signer) string {
	parts := make([]string, len(ss))
	for i, s := range ss {
		parts[i] = s.Role + ":" + s.Kid
	}
	return strings.Join(parts, " ")
}
