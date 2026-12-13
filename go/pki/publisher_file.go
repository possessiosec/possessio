// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki

import (
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"possessiosec.com/possessio/go/jsonstrict"
)

// FileCRLNumberStore é o contador em um arquivo JSON estrito, 0600:
//
//	{"version":1,"issuers":{"<keyIdentifier em hex>":{"number":"7","tbs_sha256":"<64 hex>"}}}
//
// O número vai como texto decimal (o cRLNumber tem até 20 octetos). Cada gravação é atômica: arquivo
// temporário no mesmo diretório, fsync, rename e fsync do diretório. O compare-and-set é serializado por
// um mutex por caminho no processo e, em Unix, por flock num arquivo .lock ao lado (outro processo no mesmo
// host). Arquivo legível ou gravável por outros, link simbólico ou JSON fora do formato: ErrCRLNumberStore,
// e o publicador não assina (falha fechado). Apagar o arquivo zera o contador: por isso o monitor do edge
// guarda o próprio estado (CRLMonitor) e acusa a regressão.
type FileCRLNumberStore struct{ path string }

// NewFileCRLNumberStore usa path; o arquivo é criado na primeira gravação.
func NewFileCRLNumberStore(path string) *FileCRLNumberStore {
	return &FileCRLNumberStore{path: filepath.Clean(path)}
}

var fileLocks sync.Map // caminho absoluto → *sync.Mutex

func (s *FileCRLNumberStore) mutex() *sync.Mutex {
	k := s.path
	if a, err := filepath.Abs(k); err == nil {
		k = a
	}
	m, _ := fileLocks.LoadOrStore(k, &sync.Mutex{})
	return m.(*sync.Mutex)
}

func fileErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrCRLNumberStore, fmt.Sprintf(format, a...))
}

// Load implementa CRLNumberStore.
func (s *FileCRLNumberStore) Load(issuer string) (*CRLRecord, error) {
	m := s.mutex()
	m.Lock()
	defer m.Unlock()
	all, err := s.read()
	if err != nil {
		return nil, err
	}
	r, ok := all[issuer]
	if !ok {
		return nil, nil
	}
	return copyRecord(r), nil
}

// CompareAndSet implementa CRLNumberStore.
func (s *FileCRLNumberStore) CompareAndSet(issuer string, old *big.Int, rec CRLRecord) error {
	if !validIssuerKey(issuer) {
		return fileErr("chave de intermediária inválida")
	}
	m := s.mutex()
	m.Lock()
	defer m.Unlock()
	unlock, err := lockFile(s.path + ".lock")
	if err != nil {
		return fileErr("trava: %v", err)
	}
	defer unlock()
	all, err := s.read()
	if err != nil {
		return err
	}
	cur, ok := all[issuer]
	if err := casCheck(ok, cur.Number, old, rec); err != nil {
		return err
	}
	all[issuer] = *copyRecord(rec)
	return s.write(all)
}

func (s *FileCRLNumberStore) read() (map[string]CRLRecord, error) {
	fi, err := os.Lstat(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]CRLRecord{}, nil
	}
	if err != nil {
		return nil, fileErr("%v", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fileErr("%s não é arquivo comum", s.path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fileErr("%s com modo %v; precisa ser 0600", s.path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return nil, fileErr("%v", err)
	}
	return parseCRLNumbers(b)
}

func parseCRLNumbers(b []byte) (map[string]CRLRecord, error) {
	bad := fileErr("estado do contador fora do formato")
	top, err := jsonstrict.ParseObject(string(b))
	if err != nil || !onlyKeys(top, []string{"version", "issuers"}, []string{"version", "issuers"}) {
		return nil, bad
	}
	if v, ok := top["version"].(int64); !ok || v != 1 {
		return nil, bad
	}
	issuers, ok := top["issuers"].(map[string]any)
	if !ok {
		return nil, bad
	}
	out := map[string]CRLRecord{}
	for k, v := range issuers {
		e, ok := v.(map[string]any)
		if !validIssuerKey(k) || !ok || !onlyKeys(e, []string{"number"}, []string{"number", "tbs_sha256"}) {
			return nil, bad
		}
		ns, ok := e["number"].(string)
		if !ok || !decimal(ns) {
			return nil, bad
		}
		n, _ := new(big.Int).SetString(ns, 10)
		if validNumber(n) != nil {
			return nil, bad
		}
		r := CRLRecord{Number: n}
		if d, present := e["tbs_sha256"]; present {
			ds, ok := d.(string)
			if !ok || len(ds) != 64 || !lowerHex(ds) {
				return nil, bad
			}
			r.TBSDigest = mustHex(ds)
		}
		out[k] = r
	}
	return out, nil
}

func (s *FileCRLNumberStore) write(all map[string]CRLRecord) error {
	keys := make([]string, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	issuers := object{}
	for _, k := range keys {
		e := object{{"number", all[k].Number.String()}}
		if len(all[k].TBSDigest) > 0 {
			e = append(e, kv{"tbs_sha256", fmt.Sprintf("%x", all[k].TBSDigest)})
		}
		issuers = append(issuers, kv{k, e})
	}
	body := jsonString(object{{"version", int64(1)}, {"issuers", issuers}}) + "\n"
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".crl-numbers-*")
	if err != nil {
		return fileErr("%v", err)
	}
	name := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fileErr("%v", err)
	}
	if _, err := tmp.WriteString(body); err != nil {
		return fileErr("%v", err)
	}
	if err := tmp.Sync(); err != nil {
		return fileErr("%v", err)
	}
	if err := tmp.Close(); err != nil {
		return fileErr("%v", err)
	}
	if err := os.Rename(name, s.path); err != nil {
		return fileErr("%v", err)
	}
	done = true
	d, err := os.Open(filepath.Clean(dir)) // diretório do próprio arquivo de estado
	if err != nil {
		return fileErr("%v", err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fileErr("fsync do diretório: %v", err)
	}
	return nil
}

func onlyKeys(m map[string]any, required, allowed []string) bool {
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	for k := range m {
		if !slices.Contains(allowed, k) {
			return false
		}
	}
	return true
}

func decimal(s string) bool {
	if s == "" || len(s) > 49 || s[0] == '0' {
		return false
	}
	return strings.Trim(s, "0123456789") == ""
}

func lowerHex(s string) bool { return strings.Trim(s, "0123456789abcdef") == "" }

func validIssuerKey(k string) bool {
	return len(k) >= 2 && len(k) <= 128 && len(k)%2 == 0 && lowerHex(k)
}

func mustHex(s string) []byte {
	b := make([]byte, len(s)/2)
	for i := range b {
		var v byte
		for j := 2 * i; j < 2*i+2; j++ {
			c := s[j] // byte: sem conversão de rune; lowerHex já garantiu 0-9a-f
			v <<= 4
			if c >= 'a' {
				v |= c - 'a' + 10
			} else {
				v |= c - '0'
			}
		}
		b[i] = v
	}
	return b
}
