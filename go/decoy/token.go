// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"strconv"
	"time"
)

// Kind is the decoy type (BK-Y20..Y23).
type Kind byte

const (
	KindLink       Kind = 20 // hidden link (BK-Y20)
	KindComment    Kind = 21 // route quoted in an HTML comment (BK-Y21)
	KindField      Kind = 22 // tempting hidden field (BK-Y22)
	KindCredential Kind = 23 // fake access key in a comment (BK-Y23)
)

func (k Kind) String() string {
	switch k {
	case KindLink:
		return "link"
	case KindComment:
		return "comment"
	case KindField:
		return "field"
	case KindCredential:
		return "credential"
	}
	return "unknown"
}

func (k Kind) valid() bool { return k >= KindLink && k <= KindCredential }

// TokenLen is the length of a minted token: 16 bytes in lowercase base32 without padding.
const TokenLen = 26

// MinKeyLen is the shortest key accepted; MaxKeys bounds the ring (the current key and the ones still accepted).
const (
	MinKeyLen = 32
	MaxKeys   = 4
)

var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// epoch is day zero of the token day counter.
var epoch = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// Day is the token day of t (days since 2020-01-01 UTC).
func Day(t time.Time) uint16 {
	d := t.UTC().Sub(epoch) / (24 * time.Hour)
	if d < 0 {
		return 0
	}
	if d > 0xffff {
		return 0xffff
	}
	return uint16(d)
}

// Keyring holds the installation keys (BK-Y15): index 0 mints, every key verifies, so the previous key keeps
// working while pages served before a rotation are still open.
type Keyring struct{ keys [][]byte }

// NewKeyring copies the keys, current first.
func NewKeyring(keys ...[]byte) (*Keyring, error) {
	if len(keys) == 0 || len(keys) > MaxKeys {
		return nil, errors.New("decoy: keyring needs 1 to 4 keys")
	}
	k := &Keyring{}
	for _, x := range keys {
		if len(x) < MinKeyLen {
			return nil, errors.New("decoy: key shorter than 32 bytes")
		}
		k.keys = append(k.keys, append([]byte(nil), x...))
	}
	return k, nil
}

// Len is the number of keys in the ring.
func (k *Keyring) Len() int { return len(k.keys) }

func (k *Keyring) mac(i int, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, k.keys[i])
	h.Write([]byte("possessio-decoy/v1"))
	for _, p := range parts { // length-prefixed, so no two part lists hash alike
		h.Write([]byte(strconv.Itoa(len(p))))
		h.Write([]byte{':'})
		h.Write(p)
	}
	return h.Sum(nil)
}

// SubjectTag is the short, keyed tag of a subject carried inside a token. It does not reveal the subject.
func (k *Keyring) SubjectTag(i int, subject string) [5]byte {
	var t [5]byte
	copy(t[:], k.mac(i, []byte("subject"), []byte(subject)))
	return t
}

// Token is a verified decoy token.
type Token struct {
	Kind    Kind
	Day     uint16
	Subject [5]byte // SubjectTag under Key
	Key     int     // index of the key that verified it
}

// Mint makes the token of one decoy for one subject and day: kind, day and subject tag, then 8 bytes of MAC.
func (k *Keyring) Mint(kind Kind, subject string, day uint16) string {
	var p [8]byte
	p[0] = byte(kind)
	binary.BigEndian.PutUint16(p[1:3], day)
	tag := k.SubjectTag(0, subject)
	copy(p[3:], tag[:])
	m := k.mac(0, []byte("token"), p[:])
	return b32.EncodeToString(append(p[:], m[:8]...))
}

// Verify recognizes a token minted by any key of the ring. It never reveals why a candidate failed.
func (k *Keyring) Verify(s string) (Token, bool) {
	if len(s) != TokenLen {
		return Token{}, false
	}
	b, err := b32.DecodeString(s)
	if err != nil || len(b) != 16 {
		return Token{}, false
	}
	// 16 bytes take 26 characters with 2 bits to spare: only the spelling Mint writes is a token, or each token
	// would have four accepted spellings that differ in the last character.
	if b32.EncodeToString(b) != s {
		return Token{}, false
	}
	kind := Kind(b[0])
	if !kind.valid() {
		return Token{}, false
	}
	for i := range k.keys {
		if hmac.Equal(k.mac(i, []byte("token"), b[:8])[:8], b[8:]) {
			t := Token{Kind: kind, Day: binary.BigEndian.Uint16(b[1:3]), Key: i}
			copy(t.Subject[:], b[3:8])
			return t, true
		}
	}
	return Token{}, false
}

// SameSubject says whether the token was issued to subject.
func (k *Keyring) SameSubject(t Token, subject string) bool {
	if subject == "" || t.Key < 0 || t.Key >= len(k.keys) {
		return false
	}
	tag := k.SubjectTag(t.Key, subject)
	return subtle.ConstantTimeCompare(tag[:], t.Subject[:]) == 1
}

// pick is a deterministic index in [0, n) for one subject, day and label, under key i.
func (k *Keyring) pick(i int, label, subject string, day uint16, n int) int {
	if n <= 1 {
		return 0
	}
	var d [2]byte
	binary.BigEndian.PutUint16(d[:], day)
	m := k.mac(i, []byte("pick"), []byte(label), []byte(subject), d[:])
	x := int(m[0])<<16 | int(m[1])<<8 | int(m[2]) // 24 bits: far above any vocabulary length, no narrowing
	return x % n
}
