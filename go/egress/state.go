// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// State keeps, between restarts, who is logged in through the application's own login (BK-QC19): one file per
// application with the HMAC of each session cookie, its user and its deadline, sealed with AES-256-GCM. The key stays
// out of the directory, so a copy of the data says nothing and nobody who writes there can bind a session to a user.
type State struct {
	root    *os.Root
	key     []byte
	install string // what binds a file to this installation, in the AAD (ST-1277)
}

const (
	stateMagic  = "PSEGST1\n"
	stateSuffix = ".state"
	maxState    = 64 << 20
	maxUser     = 1024 // a longer user name is bound in memory and not kept
)

// OpenState opens the directory with the key of the file: 32 bytes or more, in hexadecimal, readable only by its
// owner. install names the installation (the internal CA certificate in the service): a file sealed by another
// installation does not open here even with the same key, because it goes into the AAD.
func OpenState(dir, keyFile string, install []byte) (*State, error) {
	st, err := os.Stat(filepath.Clean(keyFile)) // operator file named on the command line
	if err != nil {
		return nil, errors.New("egress: state key unreadable")
	}
	if !privateMode(st.Mode()) {
		return nil, errors.New("egress: the state key must be readable only by its owner (0600 or 0400)")
	}
	b, err := os.ReadFile(filepath.Clean(keyFile))
	if err != nil {
		return nil, errors.New("egress: state key unreadable")
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) < 32 {
		return nil, errors.New("egress: the state key is not 32 bytes or more in hexadecimal")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("egress: state directory unreadable")
	}
	sum := sha256.Sum256(install)
	return &State{root: root, key: key, install: hex.EncodeToString(sum[:])}, nil
}

// privateMode: only the owner of the key file can read it.
func privateMode(m fs.FileMode) bool { return m.Perm()&0o077 == 0 }

// aad binds a file to its format, its application and this installation.
func (s *State) aad(app string) []byte { return []byte(stateMagic + app + "\n" + s.install) }

func (s *State) derive(use, app string) ([]byte, error) {
	return hkdf.Key(sha256.New, s.key, nil, "possessio-egress/1 "+use+" "+app, 32)
}

func (s *State) aead(app string) (cipher.AEAD, error) {
	k, err := s.derive("state", app)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (s *State) save(app string, t *table) error {
	a, err := s.aead(app)
	if err != nil {
		return err
	}
	head := len(stateMagic) + a.NonceSize()
	buf := append(make([]byte, 0, 4096), stateMagic...)
	buf = append(buf, make([]byte, a.NonceSize())...)
	if _, err := rand.Read(buf[len(stateMagic):head]); err != nil {
		return err
	}
	buf = t.dump(buf)
	buf = a.Seal(buf[:head], buf[len(stateMagic):head], buf[head:], s.aad(app))
	tmp := app + stateSuffix + ".new"
	f, err := s.root.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(buf)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return s.root.Rename(tmp, app+stateSuffix)
}

// refusedSuffix keeps a refused file as evidence: the next save would overwrite it.
const refusedSuffix = ".recusado"

// load fills t with what has not expired. No deadline goes past limit, so a shorter lifetime applies to old logins too.
// A file it refuses is renamed to APP.state.recusado (the last one refused) before anything can overwrite it.
func (s *State) load(app string, t *table, now, limit time.Time) error {
	err := s.read(app, t, now, limit)
	if err == nil {
		return nil
	}
	if rerr := s.root.Rename(app+stateSuffix, app+stateSuffix+refusedSuffix); rerr != nil {
		return fmt.Errorf("%w; not kept as evidence: %v", err, rerr)
	}
	return fmt.Errorf("%w; kept as %s%s%s", err, app, stateSuffix, refusedSuffix)
}

func (s *State) read(app string, t *table, now, limit time.Time) error {
	st, err := s.root.Stat(app + stateSuffix)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || st.Size() > maxState {
		return errors.New("unreadable or too large")
	}
	b, err := s.root.ReadFile(app + stateSuffix)
	if err != nil {
		return errors.New("unreadable")
	}
	a, err := s.aead(app)
	if err != nil {
		return err
	}
	head := len(stateMagic) + a.NonceSize()
	if len(b) < head || string(b[:len(stateMagic)]) != stateMagic {
		return errors.New("not a state file")
	}
	plain, err := a.Open(b[head:head], b[len(stateMagic):head], b[head:], s.aad(app))
	if err != nil {
		return errors.New("altered, or sealed with another key or by another installation")
	}
	return t.restore(plain, now, limit)
}

// prune deletes the files of applications that no longer have a guard.
func (s *State) prune(keep map[string]bool) error {
	entries, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return err
	}
	var bad []error
	for _, e := range entries {
		app, ok := strings.CutSuffix(strings.TrimSuffix(e.Name(), refusedSuffix), stateSuffix)
		if ok && appName.MatchString(app) && !keep[app] {
			bad = append(bad, s.root.Remove(e.Name()))
		}
	}
	return errors.Join(bad...)
}

// dump appends the entries, oldest first: deadline (8 bytes, Unix seconds), key and value with their lengths.
func (t *table) dump(b []byte) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	for e := t.order.Front(); e != nil; e = e.Next() {
		en := e.Value.(*tentry)
		if len(en.value) > maxUser {
			continue
		}
		b = binary.BigEndian.AppendUint64(b, unixSeconds(en.exp))
		for _, s := range []string{en.key, en.value} {
			b = binary.AppendUvarint(b, uint64(len(s)))
			b = append(b, s...)
		}
	}
	return b
}

func (t *table) restore(b []byte, now, limit time.Time) error {
	bad := errors.New("damaged")
	str := func() (string, bool) {
		size, w, ok := fieldSize(b)
		if !ok {
			return "", false
		}
		s := string(b[w : w+size])
		b = b[w+size:]
		return s, true
	}
	for len(b) > 0 {
		if len(b) < 8 {
			return bad
		}
		sec := binary.BigEndian.Uint64(b)
		b = b[8:]
		k, ok1 := str()
		v, ok2 := str()
		exp, ok3 := deadline(sec)
		if !ok1 || !ok2 || !ok3 {
			return bad
		}
		if exp.After(limit) {
			exp = limit
		}
		if now.Before(exp) {
			t.put(k, v, exp)
		}
	}
	return nil
}

// maxSeconds bounds a stored deadline: far past any lifetime, far inside int64.
const maxSeconds = 1 << 40

// unixSeconds is a deadline as it is written; a moment before 1970 is written as 0.
func unixSeconds(t time.Time) uint64 {
	sec := t.Unix()
	if sec <= 0 {
		return 0
	}
	return uint64(sec)
}

// deadline reads a written deadline, refusing one past maxSeconds.
func deadline(sec uint64) (time.Time, bool) {
	if sec > maxSeconds {
		return time.Time{}, false
	}
	return time.Unix(int64(sec), 0), true
}

// fieldSize reads the length in front of a field: the size and the width of the length,
// or false when the length is unreadable, above maxUser, or past the end of b.
func fieldSize(b []byte) (size, width int, ok bool) {
	n, w := binary.Uvarint(b)
	if w <= 0 {
		return 0, 0, false
	}
	if n > maxUser {
		return 0, 0, false
	}
	size = int(n)
	if size > len(b)-w {
		return 0, 0, false
	}
	return size, w, true
}
