// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package history é a história do aparelho (spec/suite/device-history.md, S-0043): uma linha do tempo de no
// máximo 24 horas com metadados pseudonimizados de cada pedido, por aparelho e por sessão, encadeada por hash,
// congelada num pacote de evidência assinado quando um alerta dispara. Nunca guarda corpo, valor de cabeçalho,
// valor de query, token nem identificador cru (BK-DH01, BK-DH02).
package history

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"possessiosec.com/possessio/go/jsonstrict"
)

// MinKeyBytes é o menor tamanho de chave aceito (BK-DH03).
const MinKeyBytes = 32

var (
	kidRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	pseudoRe = regexp.MustCompile(`^h1\.[A-Za-z0-9._-]{1,32}\.[A-Za-z0-9_-]{22}$`)
)

// Pseudonym é h1.<kid>.base64url(HMAC-SHA-256(key, "possessio-history/1" 0 kind 0 value)[0:16]) (§3). O domínio
// não é o da telemetria: um pseudônimo do histórico não se junta com o do SIEM sem a chave.
func Pseudonym(key []byte, kid, kind, value string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("possessio-history/1\x00" + kind + "\x00" + value))
	return "h1." + kid + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// IsPseudonym diz se s tem a forma de um pseudônimo h1.
func IsPseudonym(s string) bool { return pseudoRe.MatchString(s) }

// Keyring é o arquivo de chaves do cliente: chaves com id, uma ativa. Usado pelos pseudônimos e pelo cofre.
type Keyring struct {
	active string
	keys   map[string][]byte
	ids    []string // a ativa primeiro, depois as outras em ordem
}

// NewKeyring monta o arquivo a partir das chaves; recusa id fora da gramática, chave curta ou ativa ausente.
func NewKeyring(keys map[string][]byte, active string) (*Keyring, error) {
	if len(keys) == 0 {
		return nil, errors.New("history: keyring without keys")
	}
	k := &Keyring{active: active, keys: map[string][]byte{}}
	for id, key := range keys {
		if !kidRe.MatchString(id) {
			return nil, errors.New("history: bad key id")
		}
		if len(key) < MinKeyBytes {
			return nil, errors.New("history: key shorter than 32 bytes")
		}
		k.keys[id] = append([]byte(nil), key...)
		if id != active {
			k.ids = append(k.ids, id)
		}
	}
	if _, ok := k.keys[active]; !ok {
		return nil, errors.New("history: active key not in the keyring")
	}
	sort.Strings(k.ids)
	k.ids = append([]string{active}, k.ids...)
	return k, nil
}

type keyringFile struct {
	Active string `json:"active"`
	Keys   []struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	} `json:"keys"`
}

// ParseKeyring lê {"active":"id","keys":[{"id":"id","key":"base64url"}]} com o parser estrito.
func ParseKeyring(b []byte) (*Keyring, error) {
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return nil, errors.New("history: unreadable keyring")
	}
	active, _ := m["active"].(string)
	list, _ := m["keys"].([]any)
	keys := map[string][]byte{}
	for _, x := range list {
		o, _ := x.(map[string]any)
		id, _ := o["id"].(string)
		enc, _ := o["key"].(string)
		raw, err := base64.RawURLEncoding.DecodeString(enc)
		if err != nil {
			return nil, errors.New("history: key is not base64url")
		}
		if _, dup := keys[id]; dup {
			return nil, errors.New("history: repeated key id")
		}
		keys[id] = raw
	}
	return NewKeyring(keys, active)
}

// CheckPrivate recusa arquivo de chave que grupo ou outros podem ler, ou que não é arquivo regular (BK-DH03).
func CheckPrivate(path string) error {
	st, err := os.Lstat(filepath.Clean(path))
	if err != nil {
		return err
	}
	return CheckPrivateMode(st.Mode())
}

// CheckPrivateMode é a regra de CheckPrivate sobre o modo: arquivo regular, sem leitura para grupo ou outros.
func CheckPrivateMode(m os.FileMode) error {
	if !m.IsRegular() {
		return errors.New("history: key file is not a regular file")
	}
	if m.Perm()&0o077 != 0 {
		return errors.New("history: key file readable by group or others (chmod 600)")
	}
	return nil
}

// LoadKeyring lê o arquivo de chaves depois de conferir as permissões.
func LoadKeyring(path string) (*Keyring, error) {
	if err := CheckPrivate(path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Clean(path)) // arquivo de chaves do operador, conferido acima
	if err != nil {
		return nil, err
	}
	return ParseKeyring(b)
}

// Active é o id da chave ativa.
func (k *Keyring) Active() string { return k.active }

// Key devolve uma chave pelo id.
func (k *Keyring) Key(id string) ([]byte, bool) {
	b, ok := k.keys[id]
	return b, ok
}

// Pseudonym pseudonimiza com a chave ativa.
func (k *Keyring) Pseudonym(kind, value string) string {
	return Pseudonym(k.keys[k.active], k.active, kind, value)
}

// Candidates pseudonimiza com cada chave, a ativa primeiro: a consulta por valor cru acha entradas de antes da
// rotação (ST-416).
func (k *Keyring) Candidates(kind, value string) []string {
	out := make([]string, 0, len(k.ids))
	for _, id := range k.ids {
		out = append(out, Pseudonym(k.keys[id], id, kind, value))
	}
	return out
}

// AddKey acrescenta uma chave aleatória de 32 bytes ao arquivo (criando-o com 0600) e a torna ativa.
func AddKey(path, id string) error {
	if !kidRe.MatchString(id) {
		return errors.New("history: bad key id")
	}
	path = filepath.Clean(path)
	f := keyringFile{}
	if b, err := os.ReadFile(path); err == nil { // arquivo de chaves do operador
		if err := CheckPrivate(path); err != nil {
			return err
		}
		if _, err := ParseKeyring(b); err != nil {
			return err
		}
		if err := json.Unmarshal(b, &f); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, k := range f.Keys {
		if k.ID == id {
			return errors.New("history: key id already in the keyring")
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	f.Keys = append(f.Keys, struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}{id, base64.RawURLEncoding.EncodeToString(key)})
	f.Active = id
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(path, append(b, '\n'))
}

// writePrivate grava por troca atômica com 0600.
func writePrivate(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }() // some depois do Rename; só sobra se algo falhou antes
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close() // o erro que importa é o do Chmod
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close() // o erro que importa é o da escrita
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() // o erro que importa é o do Sync
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
