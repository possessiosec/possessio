// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Installation and access codes (BK-RSUP14..RSUP17). The package an
// administrator downloads once carries install.json: the instance's id, a
// secret token and the console's grant-signing public key. For each support
// case the console signs a grant (the access code behind the access
// command) bound to that instance, the ticket, the pasted key and a short
// window; the bridge opens a session only for a valid, unused grant of a
// non-revoked installation.

// Install is install.json, written by the installer as 0600 root.
type Install struct {
	V       int       `json:"v"`
	IID     string    `json:"iid"`
	Console string    `json:"console"`
	Issuer  string    `json:"issuer"` // base64 Ed25519 public key that signs grants
	Token   string    `json:"token"`  // secret of this installation
	Created time.Time `json:"created"`
}

var (
	iidRe    = regexp.MustCompile(`^i-[a-f0-9]{16}$`)
	ticketRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/#-]{0,39}$`)
)

// ValidTicket says whether a ticket number is acceptable.
func ValidTicket(t string) bool { return ticketRe.MatchString(t) }

// CodeMinutes are the windows an access code may be used in.
var CodeMinutes = []int{5, 15, 30, 60}

// DefaultCodeMinutes is the window when the administrator picks none.
const DefaultCodeMinutes = 15

func allowedCode(m int) bool {
	for _, a := range CodeMinutes {
		if a == m {
			return true
		}
	}
	return false
}

// NewInstall draws a new installation for the console at origin.
func NewInstall(origin string, issuer ed25519.PublicKey, now time.Time) Install {
	return Install{V: 1, IID: "i-" + hex.EncodeToString(randBytes(8)), Console: origin,
		Issuer: base64.StdEncoding.EncodeToString(issuer), Token: base64.RawURLEncoding.EncodeToString(randBytes(32)), Created: now.UTC()}
}

// TokenHash is what the console keeps and compares; the token itself stays on the server.
func TokenHash(token string) string {
	h := sha256.Sum256([]byte("possessio-support/1/install\n" + token))
	return hex.EncodeToString(h[:])
}

// LoadInstall reads install.json and refuses a file others can read.
func LoadInstall(path string) (*Install, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("install.json must be 0600")
	}
	b, err := readIn(path)
	if err != nil {
		return nil, err
	}
	var in Install
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	if err := in.check(); err != nil {
		return nil, err
	}
	return &in, nil
}

func (in *Install) check() error {
	if in.V != 1 || !iidRe.MatchString(in.IID) || len(in.Token) < 40 {
		return errors.New("install.json is not valid")
	}
	if _, err := in.issuer(); err != nil {
		return err
	}
	return nil
}

func (in *Install) issuer() (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(in.Issuer)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("install.json: bad issuer key")
	}
	return ed25519.PublicKey(b), nil
}

// MachineID is a digest of /etc/machine-id: the console pins an
// installation to the first machine that used it (ST-1084).
func MachineID() string {
	b, err := os.ReadFile("/etc/machine-id")
	if err != nil || len(strings.TrimSpace(string(b))) == 0 {
		return ""
	}
	h := sha256.Sum256([]byte("possessio-support/1/machine\n" + strings.TrimSpace(string(b))))
	return hex.EncodeToString(h[:16])
}

// Grant is one access code: what the console allows for one support case.
type Grant struct {
	IID               string    `json:"iid"`
	Ticket            string    `json:"ticket"`
	SID               string    `json:"sid"`
	ClientFingerprint string    `json:"client_fingerprint"` // fingerprint of the pasted key
	Level             string    `json:"level"`
	Minutes           int       `json:"minutes"`
	CodeMinutes       int       `json:"code_minutes"`
	Operator          string    `json:"operator"`
	Nonce             string    `json:"nonce"`
	IssuedAt          time.Time `json:"iat"`
	NotAfter          time.Time `json:"exp"` // the bridge must receive it before this
}

const grantContext = "possessio-support/1/grant\n"

// GrantTTL is how long a signed grant may take from the console to the bridge.
const GrantTTL = time.Minute

// NewNonce draws a grant nonce.
func NewNonce() string { return base64.RawURLEncoding.EncodeToString(randBytes(16)) }

// SignGrant encodes and signs a grant: base64url(json) "." base64url(sig).
func SignGrant(key ed25519.PrivateKey, g Grant) string {
	p, _ := json.Marshal(g)
	sig := ed25519.Sign(key, append([]byte(grantContext), p...))
	return base64.RawURLEncoding.EncodeToString(p) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// VerifyGrant checks the signature and decodes the grant; the caller checks the fields.
func VerifyGrant(pub ed25519.PublicKey, s string) (Grant, error) {
	var g Grant
	if len(s) > 4096 {
		return g, ErrGrant
	}
	ps, ss, ok := strings.Cut(s, ".")
	if !ok {
		return g, ErrGrant
	}
	p, err1 := base64.RawURLEncoding.DecodeString(ps)
	sig, err2 := base64.RawURLEncoding.DecodeString(ss)
	if err1 != nil || err2 != nil || !ed25519.Verify(pub, append([]byte(grantContext), p...), sig) {
		return g, ErrGrant
	}
	if err := json.Unmarshal(p, &g); err != nil {
		return g, ErrGrant
	}
	return g, nil
}

// InstallStatus is what the console sees of the installation.
type InstallStatus struct {
	IID       string     `json:"iid"`
	TokenHash string     `json:"token_hash"`
	Machine   string     `json:"machine"`
	Revoked   bool       `json:"revoked"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	RevokedBy string     `json:"revoked_by,omitempty"`
}

type revocation struct {
	IID string    `json:"iid"`
	At  time.Time `json:"at"`
	By  string    `json:"by"`
}

// checkGrant runs with b.mu held. Without an installation (tests and
// the console's own unit tests) nothing is checked.
func (b *Bridge) checkGrant(req StartRequest, pk ssh.PublicKey, sid string) error {
	in := b.cfg.Install
	if in == nil {
		return nil
	}
	if b.revoked != nil {
		return ErrRevoked
	}
	if !ValidTicket(req.Ticket) {
		return ErrTicket
	}
	pub, err := in.issuer()
	if err != nil {
		return ErrGrant
	}
	g, err := VerifyGrant(pub, req.Grant)
	if err != nil {
		return ErrGrant
	}
	now := b.cfg.Now()
	switch {
	case g.IID != in.IID, g.Ticket != req.Ticket, g.SID != sid, g.ClientFingerprint != Fingerprint(pk),
		g.Level != req.Level, g.Minutes != req.Minutes, g.CodeMinutes != req.CodeMinutes, g.Operator != req.Operator:
		return ErrGrant
	case len(g.Nonce) < 16, !now.Before(g.NotAfter), g.IssuedAt.After(now.Add(GrantTTL)), g.NotAfter.Sub(g.IssuedAt) > GrantTTL:
		return ErrGrant
	}
	for n, exp := range b.seen {
		if !now.Before(exp) {
			delete(b.seen, n)
		}
	}
	if _, used := b.seen[g.Nonce]; used {
		return ErrGrant
	}
	b.seen[g.Nonce] = g.NotAfter
	b.saveSeen()
	return nil
}

func (b *Bridge) seenPath() string { return filepath.Join(b.cfg.StateDir, "grants-seen.json") }

// loadSeen keeps used nonces across a restart of the bridge within their minute.
func (b *Bridge) loadSeen() {
	data, err := readIn(b.seenPath())
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &b.seen)
	if b.seen == nil {
		b.seen = map[string]time.Time{}
	}
}

func (b *Bridge) saveSeen() {
	data, _ := json.Marshal(b.seen)
	tmp := b.seenPath() + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, b.seenPath())
	}
}

// RevokeInstall makes this installation useless (BK-RSUP16): no session
// opens again until a new package is installed, and an open one ends now.
func (b *Bridge) RevokeInstall(by string) error {
	b.mu.Lock()
	in := b.cfg.Install
	if in == nil {
		b.mu.Unlock()
		return ErrNone
	}
	r := revocation{IID: in.IID, At: b.cfg.Now().UTC(), By: by}
	data, _ := json.Marshal(r)
	if err := os.WriteFile(filepath.Join(b.cfg.StateDir, "install.revoked"), data, 0o600); err != nil {
		b.mu.Unlock()
		return err
	}
	b.revoked = &r
	s := b.s
	b.mu.Unlock()
	if s != nil {
		b.end(s, "install_revoked", by)
	}
	return nil
}
