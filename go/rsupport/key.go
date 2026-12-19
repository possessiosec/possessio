// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package rsupport is the server side of remote support (S-0069): an
// administrator pastes the support team's public key in the console and
// opens a session for a bounded time; support reaches an SSH server embedded
// here through a WebSocket behind a secret HTTPS path; every command and its
// output are recorded and shown live, and when the session ends (time, button
// or console gone) the account, its sudo rule and the key are removed.
package rsupport

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Levels of access (BK-RSUP04). Full is the default the administrator sees.
const (
	LevelFull   = "full"   // sudo for everything, only while the session lasts
	LevelAdjust = "adjust" // sudo only for possessioctl; anything else becomes a one-time request
	LevelRead   = "read"   // no sudo; reads logs through the log groups
)

// ValidLevel says whether l is one of the three levels.
func ValidLevel(l string) bool { return l == LevelFull || l == LevelAdjust || l == LevelRead }

// Account is the system user support signs in as (BK-RSUP06).
const Account = "possessio-support"

// AllowedMinutes are the durations (BK-RSUP03): a choice among 30 min, 1 h, 4 h and 8 h, extended by
// 30 min at a time, never beyond 8 h from the start.
var AllowedMinutes = []int{30, 60, 240, 480}

const (
	MaxMinutes    = 480
	ExtendMinutes = 30
)

var (
	sidRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{3,39}$`)
	commentRe = regexp.MustCompile(`^possessio-([a-z0-9][a-z0-9-]{3,39})$`)
)

// ValidSID says whether s can name a session (and the key file on support's side).
func ValidSID(s string) bool { return sidRe.MatchString(s) }

// ParseKey accepts exactly one ssh-ed25519 public key on one line, with no
// options in front (BK-RSUP02). It returns the key and the session id carried
// in the comment "possessio-<sid>", empty when the comment has another shape.
func ParseKey(line string) (ssh.PublicKey, string, error) {
	line = strings.TrimSpace(line)
	if line == "" || len(line) > 512 || strings.ContainsAny(line, "\r\n\x00") {
		return nil, "", errors.New("one line with one key")
	}
	f := strings.Fields(line)
	if len(f) < 2 || len(f) > 3 || f[0] != ssh.KeyAlgoED25519 {
		return nil, "", errors.New("only ssh-ed25519, without options")
	}
	pk, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(opts) != 0 || len(rest) != 0 || pk.Type() != ssh.KeyAlgoED25519 {
		return nil, "", errors.New("not a valid ssh-ed25519 key")
	}
	sid := ""
	if m := commentRe.FindStringSubmatch(comment); m != nil {
		sid = m[1]
	}
	return pk, sid, nil
}

// Fingerprint is OpenSSH's SHA256:... form.
func Fingerprint(pk ssh.PublicKey) string { return ssh.FingerprintSHA256(pk) }

// FingerprintOfBlob is the same for a wire-format key.
func FingerprintOfBlob(blob []byte) string {
	h := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// NewSecret draws the 128-bit path secret (BK-RSUP05).
func NewSecret() string { return base64.RawURLEncoding.EncodeToString(randBytes(16)) }

// NewSID draws a session id when the key carried none.
func NewSID() string { return "s-" + hex.EncodeToString(randBytes(5)) }

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("rsupport: no randomness: " + err.Error())
	}
	return b
}
