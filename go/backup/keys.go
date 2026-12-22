// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package backup keeps encrypted copies of the console's and the suite's
// configuration (S-0072): it collects a fixed list of folders, seals them to
// a recovery key that stays outside the server, rotates old copies and
// restores one after showing what changes.
//
// The server holds only the public half of the recovery key, so whoever takes
// the folder of copies, or the server itself, cannot read an older copy. Each
// copy is signed by the server; the recovery key carries the fingerprint of
// the signing key, so a copy made by somebody else is refused at restore.
package backup

import (
	"crypto/hpke"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"possessiosec.com/possessio/go/internal/pqc"
)

// Names inside the key folder (/etc/possessio/backup, 0700 root). The folder
// never enters a copy.
// One file, so that the two halves always belong to the same recovery key: the
// signing key (pqc.PrivateKeySize bytes) and then the recovery public key.
const serverKeyFile = "server.keys"

const (
	recoveryPrefix = "POSSESSIO-RECOVERY-1-"
	seedSize       = 32 // private key of MLKEM768-X25519 as serialized by RFC 9180 / the hybrid draft
	checkSize      = 4
)

// Errors a caller may tell apart.
var (
	ErrNoKeys      = errors.New("backup: no keys on this server (run init)")
	ErrKeysExist   = errors.New("backup: keys already exist")
	ErrRecoveryKey = errors.New("backup: not a recovery key (copied incompletely?)")
	ErrWrongKey    = errors.New("backup: this recovery key does not open this copy")
	ErrSignature   = errors.New("backup: signature does not match: the copy was changed or was not made by this installation")
	ErrFormat      = errors.New("backup: not a Possessio backup file")
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func kem() hpke.KEM { return hpke.MLKEM768X25519() }

// Recovery is the key that opens copies: the decryption key and the
// fingerprint of the server's signing key. It never stays on the server.
type Recovery struct {
	priv   hpke.PrivateKey
	signer [sha256.Size]byte
}

// String encodes the key in one line for a password manager or a printed sheet.
func (r *Recovery) String() string {
	seed, err := r.priv.Bytes()
	if err != nil {
		return ""
	}
	raw := append(append([]byte{}, seed...), r.signer[:]...)
	sum := sha256.Sum256(raw)
	return recoveryPrefix + b32.EncodeToString(append(raw, sum[:checkSize]...))
}

// ID names the key pair in screens and file headers.
func (r *Recovery) ID() string { return keyID(r.priv.PublicKey().Bytes()) }

func keyID(pub []byte) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// ParseRecovery reads the line written by String; spaces and line breaks that
// a printed copy adds are ignored, and comment lines starting with # too.
func ParseRecovery(text string) (*Recovery, error) {
	var b strings.Builder
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			b.WriteString(strings.Join(strings.Fields(l), ""))
		}
	}
	s, ok := strings.CutPrefix(strings.ToUpper(b.String()), recoveryPrefix)
	if !ok {
		return nil, ErrRecoveryKey
	}
	raw, err := b32.DecodeString(s)
	if err != nil || len(raw) != seedSize+sha256.Size+checkSize {
		return nil, ErrRecoveryKey
	}
	body, check := raw[:seedSize+sha256.Size], raw[seedSize+sha256.Size:]
	sum := sha256.Sum256(body)
	if subtle.ConstantTimeCompare(sum[:checkSize], check) != 1 {
		return nil, ErrRecoveryKey
	}
	priv, err := kem().NewPrivateKey(body[:seedSize])
	if err != nil {
		return nil, ErrRecoveryKey
	}
	r := &Recovery{priv: priv}
	copy(r.signer[:], body[seedSize:])
	return r, nil
}

// Keys is what the server keeps: seal to pub, sign with sign.
type Keys struct {
	pub  hpke.PublicKey
	sign *pqc.PrivateKey
}

// ID is the ID of the recovery key the copies are sealed to.
func (k *Keys) ID() string { return keyID(k.pub.Bytes()) }

// Matches says whether r is the recovery key of this server's copies.
func (k *Keys) Matches(r *Recovery) bool {
	fp := sha256.Sum256(k.sign.Public().Bytes())
	return k.ID() == r.ID() && subtle.ConstantTimeCompare(fp[:], r.signer[:]) == 1
}

// CreateKeys draws both key pairs, hands the recovery key to save and only
// then stores the server's half in dir: a server never seals to a key nobody
// has. replace allows a new pair over an existing one; older copies keep
// needing the older recovery key.
func CreateKeys(dir string, replace bool, save func(*Recovery) error) error {
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() // o arquivo já foi sincronizado
	if _, err := root.Lstat(serverKeyFile); err == nil && !replace {
		return ErrKeysExist
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	priv, err := kem().GenerateKey()
	if err != nil {
		return err
	}
	sk, err := pqc.GenerateKey()
	if err != nil {
		return err
	}
	if err := save(&Recovery{priv: priv, signer: sha256.Sum256(sk.Public().Bytes())}); err != nil {
		return err
	}
	return writeAtomic(root, serverKeyFile, append(append([]byte{}, sk.Bytes()...), priv.PublicKey().Bytes()...), 0o600)
}

// LoadKeys reads the server's half.
func LoadKeys(dir string) (*Keys, error) {
	root, err := os.OpenRoot(filepath.Clean(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoKeys
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }() // só leitura
	b, err := root.ReadFile(serverKeyFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoKeys
	}
	if err != nil {
		return nil, err
	}
	bad := errors.New("backup: " + serverKeyFile + " unreadable")
	if len(b) <= pqc.PrivateKeySize {
		return nil, bad
	}
	sk, err := pqc.NewPrivateKey(b[:pqc.PrivateKeySize])
	if err != nil {
		return nil, bad
	}
	pub, err := kem().NewPublicKey(b[pqc.PrivateKeySize:])
	if err != nil {
		return nil, bad
	}
	return &Keys{pub: pub, sign: sk}, nil
}

// writeAtomic writes name through a temporary file synced to disk.
func writeAtomic(root *os.Root, name string, b []byte, mode fs.FileMode) error {
	tmp := name + ".tmp"
	_ = root.Remove(tmp) // sobra de uma execução interrompida
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		_ = root.Remove(tmp) // o arquivo anterior continua íntegro
	}
	return err
}
