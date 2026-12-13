// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"possessiosec.com/possessio/go/console/webauthn"
)

// Operator is a person who signs in to the console. Signing in is not
// signing orders: operator keys for the fence and policy stay with each
// operator, outside the console (S-0041).
type Operator struct {
	Name        string          `json:"name"`
	Role        string          `json:"role,omitempty"` // admin or approver; empty (older files) reads as admin
	UserID      []byte          `json:"user_id"`
	Created     time.Time       `json:"created"`
	Credentials []StoredPasskey `json:"credentials"`
	SSO         []SSOLink       `json:"sso,omitempty"`
}

// StoredPasskey is a registered passkey.
type StoredPasskey struct {
	webauthn.Credential
	Created  time.Time `json:"created"`
	LastUsed time.Time `json:"last_used,omitempty"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

var errNameTaken = errors.New("console: operator exists")

const operatorsFile = "operators.json"

type operators struct {
	mu   sync.Mutex
	root *os.Root
	list []Operator
}

func loadOperators(dir string) (*operators, error) {
	root, err := os.OpenRoot(filepath.Clean(dir)) // the state files never leave this directory
	if err != nil {
		return nil, err
	}
	o := &operators{root: root}
	b, err := root.ReadFile(operatorsFile)
	if os.IsNotExist(err) {
		return o, nil
	}
	if err != nil {
		return nil, err
	}
	var f struct {
		Version   int        `json:"version"`
		Operators []Operator `json:"operators"`
	}
	if err := json.Unmarshal(b, &f); err != nil || f.Version != 1 {
		return nil, errors.New("console: operators.json unreadable")
	}
	o.list = f.Operators
	return o, nil
}

// save writes atomically, 0600; callers hold mu.
func (o *operators) save() error {
	b, err := json.MarshalIndent(struct {
		Version   int        `json:"version"`
		Operators []Operator `json:"operators"`
	}{1, o.list}, "", "  ")
	if err != nil {
		return err
	}
	tmp := operatorsFile + ".tmp"
	f, err := o.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = o.root.Remove(tmp) // o original continua íntegro
		return err
	}
	return o.root.Rename(tmp, operatorsFile)
}

func (o *operators) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.list)
}

func (o *operators) exists(name string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, op := range o.list {
		if op.Name == name {
			return true
		}
	}
	return false
}

func (o *operators) add(op Operator) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, x := range o.list {
		if x.Name == op.Name {
			return errNameTaken
		}
	}
	o.list = append(o.list, op)
	if err := o.save(); err != nil {
		o.list = o.list[:len(o.list)-1]
		return err
	}
	return nil
}

func (o *operators) credentialIDs() [][]byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out [][]byte
	for _, op := range o.list {
		for _, c := range op.Credentials {
			out = append(out, c.ID)
		}
	}
	return out
}

// find returns the operator name and credential for id.
func (o *operators) find(id []byte) (string, webauthn.Credential, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, op := range o.list {
		for _, c := range op.Credentials {
			if string(c.ID) == string(id) {
				return op.Name, c.Credential, true
			}
		}
	}
	return "", webauthn.Credential{}, false
}

// used stores the new counter of credential id.
func (o *operators) used(id []byte, count uint32, now time.Time) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := range o.list {
		for j := range o.list[i].Credentials {
			c := &o.list[i].Credentials[j]
			if string(c.ID) == string(id) {
				prev := *c
				c.SignCount, c.LastUsed = count, now
				if err := o.save(); err != nil {
					*c = prev
					return err
				}
				return nil
			}
		}
	}
	return errors.New("console: credential gone")
}

var (
	errNotFound    = errors.New("console: no such operator or passkey")
	errLastPasskey = errors.New("console: the last passkey cannot be revoked")
)

// passkeyID is the short public id of a passkey: hex of the first 8 bytes of
// SHA-256 of its credential id.
func passkeyID(cred []byte) string {
	h := sha256.Sum256(cred)
	return hex.EncodeToString(h[:8])
}

// AccountView is an operator as the operators screen shows it.
type AccountView struct {
	Name     string        `json:"name"`
	Role     string        `json:"role"`
	Created  time.Time     `json:"created"`
	Passkeys []PasskeyView `json:"passkeys"`
	SSO      []SSOView     `json:"sso"`
}

// PasskeyView is a passkey without its public key.
type PasskeyView struct {
	ID       string    `json:"id"`
	Alg      int64     `json:"alg"`
	Created  time.Time `json:"created"`
	LastUsed time.Time `json:"last_used"`
}

func (o *operators) accounts() []AccountView {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]AccountView, 0, len(o.list))
	for _, op := range o.list {
		role := op.Role
		if role == "" {
			role = RoleAdmin
		}
		a := AccountView{Name: op.Name, Role: role, Created: op.Created}
		for _, c := range op.Credentials {
			a.Passkeys = append(a.Passkeys, PasskeyView{ID: passkeyID(c.ID), Alg: c.Alg, Created: c.Created, LastUsed: c.LastUsed})
		}
		for _, l := range op.SSO {
			a.SSO = append(a.SSO, SSOView{ID: ssoID(l.Issuer, l.Subject), Issuer: l.Issuer, Created: l.Created})
		}
		out = append(out, a)
	}
	return out
}

// revoke removes one passkey; an operator left without passkeys is removed.
// It returns whether the operator is gone. The console's last passkey stays.
func (o *operators) revoke(name, id string) (bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	total := 0
	for _, op := range o.list {
		total += len(op.Credentials)
	}
	for i := range o.list {
		if o.list[i].Name != name {
			continue
		}
		for j, c := range o.list[i].Credentials {
			if passkeyID(c.ID) != id {
				continue
			}
			if total <= 1 {
				return false, errLastPasskey
			}
			prev := append([]Operator(nil), o.list...)
			prevCreds := append([]StoredPasskey(nil), o.list[i].Credentials...)
			o.list[i].Credentials = append(o.list[i].Credentials[:j:j], o.list[i].Credentials[j+1:]...)
			gone := len(o.list[i].Credentials) == 0
			if gone {
				o.list = append(o.list[:i:i], o.list[i+1:]...)
			}
			if err := o.save(); err != nil {
				o.list = prev
				o.list[i].Credentials = prevCreds
				return false, err
			}
			return gone, nil
		}
	}
	return false, errNotFound
}

// Roles of console accounts (decision of 2026-11-30).
const (
	RoleAdmin    = "admin"
	RoleApprover = "approver"
)

func (o *operators) roleOf(name string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, op := range o.list {
		if op.Name == name {
			if op.Role == "" {
				return RoleAdmin
			}
			return op.Role
		}
	}
	return ""
}

// SSOLink is a company identity (OIDC issuer and subject) linked to an
// account by the account itself while signed in with its passkey (BK-CO25).
type SSOLink struct {
	Issuer  string    `json:"issuer"`
	Subject string    `json:"subject"`
	Created time.Time `json:"created"`
}

// SSOView is a link as the operators screen shows it: no subject.
type SSOView struct {
	ID      string    `json:"id"`
	Issuer  string    `json:"issuer"`
	Created time.Time `json:"created"`
}

var errSSOTaken = errors.New("console: company identity linked to another account")

// ssoID is the short public id of a link.
func ssoID(iss, sub string) string {
	h := sha256.Sum256([]byte(iss + "\x00" + sub))
	return hex.EncodeToString(h[:8])
}

func (o *operators) findSSO(iss, sub string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, op := range o.list {
		for _, l := range op.SSO {
			if l.Issuer == iss && l.Subject == sub {
				return op.Name
			}
		}
	}
	return ""
}

func (o *operators) linkSSO(name, iss, sub string, now time.Time) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	idx := -1
	for i, op := range o.list {
		for _, l := range op.SSO {
			if l.Issuer == iss && l.Subject == sub {
				if op.Name == name {
					return nil
				}
				return errSSOTaken
			}
		}
		if op.Name == name {
			idx = i
		}
	}
	if idx < 0 {
		return errNotFound
	}
	prev := o.list[idx].SSO
	o.list[idx].SSO = append(append([]SSOLink(nil), prev...), SSOLink{Issuer: iss, Subject: sub, Created: now})
	if err := o.save(); err != nil {
		o.list[idx].SSO = prev
		return err
	}
	return nil
}

func (o *operators) unlinkSSO(name, id string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := range o.list {
		if o.list[i].Name != name {
			continue
		}
		for j, l := range o.list[i].SSO {
			if ssoID(l.Issuer, l.Subject) != id {
				continue
			}
			prev := o.list[i].SSO
			o.list[i].SSO = append(append([]SSOLink(nil), prev[:j]...), prev[j+1:]...)
			if err := o.save(); err != nil {
				o.list[i].SSO = prev
				return err
			}
			return nil
		}
	}
	return errNotFound
}
