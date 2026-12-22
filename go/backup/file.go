// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/jsonstrict"
)

// File layout: magic, header length (uint32, big endian), header (JSON, in
// the clear), HPKE encapsulated key and ciphertext, composite signature over
// the SHA-512 of everything before it. The header is bound to the ciphertext
// through the HPKE info as well.
const (
	magic     = "POSSESSIO-BACKUP-1\n"
	signCtx   = "possessio-backup/1"
	infoCtx   = "possessio-backup/1 payload "
	maxHeader = 16 << 10
	// MaxFile bounds a copy on disk and in memory.
	MaxFile = 256 << 20
)

// Why a copy was made.
const (
	ReasonChange  = "change"  // the configuration changed since the last copy
	ReasonDaily   = "daily"   // nothing changed, the interval passed
	ReasonManual  = "manual"  // asked on the server
	ReasonRestore = "restore" // made right before a restore
)

// Header is what a copy says about itself without the recovery key. No host
// name, address or file name goes here.
type Header struct {
	V       int       `json:"v"`
	Created time.Time `json:"created"`
	Version string    `json:"version"` // of the suite
	Reason  string    `json:"reason"`
	Kind    string    `json:"kind,omitempty"`  // empty: a full copy; audit or logs: a segment
	Parts   []string  `json:"parts,omitempty"` // what a full copy holds: config, console, install, vault, db
	Files   int       `json:"files"`
	Skipped int       `json:"skipped,omitempty"`
	KeyID   string    `json:"key_id"`
	Signer  []byte    `json:"signer"` // public signing key; trusted only by the fingerprint in the recovery key
}

var nameRe = regexp.MustCompile(`^possessio-config-([0-9]{8}T[0-9]{6}Z)\.pbk$`)

const stamp = "20060102T150405Z"

// FileName is the name of the copy made at t.
func FileName(t time.Time) string { return "possessio-config-" + t.UTC().Format(stamp) + ".pbk" }

// ValidName says whether n is the name of a copy, and when it was made.
func ValidName(n string) (time.Time, bool) {
	m := nameRe.FindStringSubmatch(n)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse(stamp, m[1])
	return t, err == nil
}

func suite() (hpke.KDF, hpke.AEAD) { return hpke.HKDFSHA256(), hpke.AES256GCM() }

// maxSealed is MaxFile; tests lower it.
var maxSealed = MaxFile

func info(header []byte) []byte {
	h := sha512.Sum512(header)
	return append([]byte(infoCtx), h[:]...)
}

// ErrTooLarge means the finished copy is past MaxFile.
var ErrTooLarge = errors.New("backup: copy larger than the limit")

func seal(k *Keys, h Header, payload []byte) ([]byte, error) {
	h.V, h.KeyID, h.Signer = 1, k.ID(), k.sign.Public().Bytes()
	hb, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	n := len(hb)
	if n > maxHeader || n < 0 {
		return nil, errors.New("backup: header too large")
	}
	kdf, aead := suite()
	ct, err := hpke.Seal(k.pub, kdf, aead, info(hb), payload)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString(magic)
	b.Write(binary.BigEndian.AppendUint32(nil, uint32(n)))
	b.Write(hb)
	b.Write(ct)
	d := sha512.Sum512(b.Bytes())
	sig, err := k.sign.Sign(d[:], signCtx)
	if err != nil {
		return nil, err
	}
	b.Write(sig)
	if b.Len() > maxSealed {
		return nil, ErrTooLarge
	}
	return b.Bytes(), nil
}

// split separates the parts and checks the signature with the key the header
// carries. That alone proves the file is whole, not who made it.
func split(b []byte) (h Header, header, ct []byte, err error) {
	fixed := len(magic) + 4
	if len(b) < fixed || string(b[:len(magic)]) != magic {
		return h, nil, nil, ErrFormat
	}
	n := int(binary.BigEndian.Uint32(b[len(magic):fixed]))
	if n > maxHeader || len(b) < fixed+n+pqc.SignatureSize {
		return h, nil, nil, ErrFormat
	}
	header = b[fixed : fixed+n]
	if h, err = parseHeader(header); err != nil {
		return h, nil, nil, err
	}
	end := len(b) - pqc.SignatureSize
	pub, err := pqc.NewPublicKey(h.Signer)
	if err != nil {
		return h, nil, nil, ErrFormat
	}
	d := sha512.Sum512(b[:end])
	if !pqc.Verify(pub, d[:], signCtx, b[end:]) {
		return h, nil, nil, ErrSignature
	}
	return h, header, b[fixed+n : end], nil
}

func parseHeader(b []byte) (Header, error) {
	var h Header
	if _, err := jsonstrict.ParseObject(string(b)); err != nil {
		return h, ErrFormat
	}
	if err := json.Unmarshal(b, &h); err != nil || h.V != 1 {
		return h, ErrFormat
	}
	return h, nil
}

// open checks who made the copy and decrypts it.
func open(r *Recovery, b []byte) (Header, []byte, error) {
	h, header, ct, err := split(b)
	if err != nil {
		return h, nil, err
	}
	if h.KeyID != r.ID() {
		return h, nil, ErrWrongKey
	}
	fp := sha256.Sum256(h.Signer)
	if subtle.ConstantTimeCompare(fp[:], r.signer[:]) != 1 {
		return h, nil, ErrSignature
	}
	kdf, aead := suite()
	p, err := hpke.Open(r.priv, kdf, aead, info(header), ct)
	if err != nil {
		return h, nil, ErrWrongKey
	}
	return h, p, nil
}

// readHeader reads only the header of a copy, for listings.
func readHeader(f io.Reader) (Header, error) {
	fixed := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(f, fixed); err != nil || string(fixed[:len(magic)]) != magic {
		return Header{}, ErrFormat
	}
	n := binary.BigEndian.Uint32(fixed[len(magic):])
	if n > maxHeader {
		return Header{}, ErrFormat
	}
	hb := make([]byte, n)
	if _, err := io.ReadFull(f, hb); err != nil {
		return Header{}, ErrFormat
	}
	return parseHeader(hb)
}

// ReadFile reads a copy from any path, up to MaxFile.
func ReadFile(path string) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // só leitura
	b, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFile {
		return nil, ErrFormat
	}
	return b, nil
}
