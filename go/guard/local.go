// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"possessiosec.com/possessio/go/gate"
)

// LocalFormat is the file of contracts of one installation (BK-G94): the
// contracts of each application of apps.env, each with the mode the operator
// gave it, and a sequence that only grows.
const LocalFormat = "possessio-guard-file/1"

// The three files of the folder the gate and the console read. The private
// key is never there: it stays with the root account of the server.
const (
	LocalContracts = "contracts.json"
	LocalSignature = "contracts.json.sig" // base64 of the DER signature of openssl dgst -sha256 -sign
	LocalPublicKey = "operator.pub"       // PEM, ECDSA P-256
)

// localName is the grammar of an application name in apps.env: the name ends up in commands and in the decision log.
var localName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

const maxLocalFile = 4 << 20

// Reasons a local file is not used.
var (
	ErrLocalAbsent    = errors.New("no contracts file")
	ErrLocalKey       = errors.New("operator public key missing or not ECDSA P-256")
	ErrLocalUnsigned  = errors.New("contracts file without a signature")
	ErrLocalSignature = errors.New("signature does not match the contracts file and the operator key")
	ErrLocalInvalid   = errors.New("contracts file refused")
)

// LocalReason is the short code of an error of ReadLocal, for logs and screens.
func LocalReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrLocalAbsent):
		return "absent"
	case errors.Is(err, ErrLocalKey):
		return "key"
	case errors.Is(err, ErrLocalUnsigned):
		return "unsigned"
	case errors.Is(err, ErrLocalSignature):
		return "signature"
	case errors.Is(err, ErrLocalInvalid):
		return "invalid"
	}
	return "unreadable"
}

// LocalApp is one application of the file. Mode is the operator's: it caps
// the modes written in the contract, so a contract that says enforce (the
// default of the format) still only observes until the operator promotes it.
type LocalApp struct {
	Name      string
	Mode      Mode
	Contracts *ContractSet // as written, before the cap

	inForce, observed *Policy
}

// LocalFile is a contracts file already parsed; Digest is the SHA-256 of its bytes.
type LocalFile struct {
	Sequence int64
	Digest   string
	Apps     []*LocalApp
}

// App finds an application by name, or nil.
func (f *LocalFile) App(name string) *LocalApp {
	if f == nil {
		return nil
	}
	for _, a := range f.Apps {
		if a.Name == name {
			return a
		}
	}
	return nil
}

func invalid(f string, a ...any) error {
	return fmt.Errorf("%w: "+f, append([]any{ErrLocalInvalid}, a...)...)
}

// ParseLocal reads the content without looking at a signature: only the
// signing command and the tests use it directly.
func ParseLocal(payload []byte) (*LocalFile, error) {
	root, err := ParseJSON(payload)
	if err != nil {
		return nil, invalid("not strict JSON")
	}
	m, ok := root.(*Object)
	if !ok {
		return nil, invalid("must be an object")
	}
	for _, k := range m.Keys {
		if k != "format" && k != "sequence" && k != "applications" {
			return nil, invalid("unknown key %q", k)
		}
	}
	if m.Get("format") != LocalFormat {
		return nil, invalid("format must be %s", LocalFormat)
	}
	seq, ok := m.Get("sequence").(int64)
	if !ok || seq <= 0 {
		return nil, invalid("sequence must be a positive integer")
	}
	list, ok := m.Get("applications").([]any)
	if !ok {
		return nil, invalid("applications must be a list")
	}
	f := &LocalFile{Sequence: seq, Digest: sha256Hex(payload)}
	for _, x := range list {
		o, ok := x.(*Object)
		if !ok {
			return nil, invalid("application must be an object")
		}
		for _, k := range o.Keys {
			if k != "mode" && k != "contracts" {
				return nil, invalid("unknown key %q in an application", k)
			}
		}
		mode, ok := parseMode(o.Get("mode"))
		if !ok {
			return nil, invalid("application mode must be off, monitor or enforce")
		}
		c, err := compileTree(o.Get("contracts"))
		if err != nil {
			return nil, invalid("%s", err)
		}
		if !localName.MatchString(c.Application) {
			return nil, invalid("application %q is not a name of apps.env", c.Application)
		}
		if f.App(c.Application) != nil {
			return nil, invalid("application %q twice", c.Application)
		}
		f.Apps = append(f.Apps, newLocalApp(mode, c))
	}
	sort.Slice(f.Apps, func(i, j int) bool { return f.Apps[i].Name < f.Apps[j].Name })
	return f, nil
}

func newLocalApp(mode Mode, c *ContractSet) *LocalApp {
	policy := func(limit Mode) *Policy {
		return &Policy{Contracts: capModes(c, limit), Options: Options{RequireSeenBody: true}}
	}
	return &LocalApp{Name: c.Application, Mode: mode, Contracts: c, inForce: policy(mode), observed: policy(min(mode, Monitor))}
}

// capModes copies the set with no mode above limit.
func capModes(c *ContractSet, limit Mode) *ContractSet {
	n := *c
	n.Mode = min(c.Mode, limit)
	n.Routes = make([]*RouteContract, len(c.Routes))
	for i, r := range c.Routes {
		x := *r
		x.Mode = min(r.Mode, limit)
		n.Routes[i] = &x
	}
	return &n
}

// Bytes is the canonical content, to be signed.
func (f *LocalFile) Bytes() []byte {
	m := newObject()
	m.put("format", LocalFormat)
	m.put("sequence", f.Sequence)
	apps := []any{}
	for _, a := range f.Apps {
		o := newObject()
		o.put("mode", a.Mode.String())
		c, _ := ParseJSON(a.Contracts.canonical)
		o.put("contracts", c)
		apps = append(apps, o)
	}
	m.put("applications", apps)
	return Canonical(m)
}

// With is the next version of the file, with one application put, changed or
// (contracts nil) removed. f may be nil: the first version.
func (f *LocalFile) With(name string, mode Mode, contracts *ContractSet) *LocalFile {
	n := &LocalFile{Sequence: 1}
	if f != nil {
		n.Sequence = f.Sequence + 1
		for _, a := range f.Apps {
			if a.Name != name {
				n.Apps = append(n.Apps, a)
			}
		}
	}
	if contracts != nil {
		n.Apps = append(n.Apps, newLocalApp(mode, contracts))
	}
	sort.Slice(n.Apps, func(i, j int) bool { return n.Apps[i].Name < n.Apps[j].Name })
	n.Digest = sha256Hex(n.Bytes())
	return n
}

// ParseOperatorKey reads the PEM public key of the operator.
func ParseOperatorKey(raw []byte) (*ecdsa.PublicKey, error) {
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != "PUBLIC KEY" || len(strings.TrimSpace(string(rest))) > 0 {
		return nil, ErrLocalKey
	}
	k, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return nil, ErrLocalKey
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, ErrLocalKey
	}
	return pub, nil
}

// VerifyLocal checks the signature before anything of the content is read.
func VerifyLocal(payload, sig, key []byte) (*LocalFile, error) {
	pub, err := ParseOperatorKey(key)
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(sig))) == 0 {
		return nil, ErrLocalUnsigned
	}
	der, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(sig)))
	h := sha256.Sum256(payload)
	if err != nil || !ecdsa.VerifyASN1(pub, h[:], der) {
		return nil, ErrLocalSignature
	}
	return ParseLocal(payload)
}

// ReadLocal reads and verifies the folder.
func ReadLocal(dir string) (*LocalFile, error) {
	payload, err := readLocal(dir, LocalContracts)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrLocalAbsent
	}
	if err != nil {
		return nil, err
	}
	key, err := readLocal(dir, LocalPublicKey)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrLocalKey
	}
	if err != nil {
		return nil, err
	}
	sig, err := readLocal(dir, LocalSignature)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrLocalUnsigned
	}
	if err != nil {
		return nil, err
	}
	return VerifyLocal(payload, sig, key)
}

func readLocal(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir) // a link in the folder does not lead out of it
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read only
	b, err := io.ReadAll(io.LimitReader(f, maxLocalFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxLocalFile {
		return nil, invalid("%s above %d bytes", name, maxLocalFile)
	}
	return b, nil
}

// LocalDiff says what the new file changes: one line per application that
// entered, left or changed mode or contract. loosens is true when a request
// refused by the old file could pass with the new one.
func LocalDiff(old, neu *LocalFile) (lines []string, loosens bool) {
	names := map[string]bool{}
	for _, f := range []*LocalFile{old, neu} {
		if f != nil {
			for _, a := range f.Apps {
				names[a.Name] = true
			}
		}
	}
	for _, n := range sortedNames(names) {
		o, x := old.App(n), neu.App(n)
		switch {
		case o == nil:
			lines = append(lines, n+": added in "+x.Mode.String())
		case x == nil:
			lines = append(lines, n+": removed")
			loosens = loosens || o.Mode == Enforce
		default:
			if o.Mode != x.Mode {
				lines = append(lines, n+": "+o.Mode.String()+" -> "+x.Mode.String())
			}
			if o.Contracts.digest != x.Contracts.digest {
				lines = append(lines, n+": contract changed")
			}
			if o.Mode == Enforce && len(DiffReasons(o.inForce.Contracts, x.inForce.Contracts)) > 0 {
				loosens = true
			}
		}
	}
	return lines, loosens
}

func sortedNames(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// LocalExtension puts the contracts of the local file in the gate (BK-G94).
// The route id of the gate is the name of the application, so each contract
// only sees the requests of its own application. It refuses only when the
// application is in enforce in the file and the route is in enforce in the
// gate; in any other case it records what it would refuse and lets it pass.
type LocalExtension struct {
	guard *Guard
	file  atomic.Pointer[LocalFile]
}

// NewLocalExtension starts with no contracts: everything passes.
func NewLocalExtension() *LocalExtension { return &LocalExtension{guard: New(nopTelemetry{})} }

// Name is the short name for logs.
func (*LocalExtension) Name() string { return "guard" }

// Install puts a verified file in force.
func (x *LocalExtension) Install(f *LocalFile) { x.file.Store(f) }

// Current is the file in force, or nil.
func (x *LocalExtension) Current() *LocalFile { return x.file.Load() }

// Review implements gate.DecisionExtension. A failure inside an observation
// never refuses; in enforce the gate turns it into a 503.
func (x *LocalExtension) Review(ctx *gate.Context, proposed gate.Decision) (*gate.Decision, error) {
	if !proposed.Forward {
		return nil, nil
	}
	a := x.file.Load().App(ctx.RouteID)
	if a == nil || a.Mode == Off {
		return nil, nil
	}
	policy := a.observed
	if ctx.Mode == "enforce" {
		policy = a.inForce
	}
	d, err := x.evaluate(policy, ctx.Request)
	if err != nil {
		if a.Mode == Enforce && ctx.Mode == "enforce" {
			return nil, err
		}
		note(ctx, gate.Finding{Action: "failed", Type: "internal"})
		return nil, nil
	}
	if d.Forwards() {
		if len(d.WouldDeny) > 0 {
			note(ctx, gate.Finding{Action: "would_deny", Type: d.WouldDeny[0].Type, Field: d.WouldDeny[0].Path})
		}
		return nil, nil
	}
	note(ctx, gate.Finding{Action: "deny", Type: d.Violation, Field: d.FieldPath})
	return refusal(d, proposed), nil
}

func (x *LocalExtension) evaluate(p *Policy, q *gate.CheckRequest) (d Decision, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("guard: %v", r)
		}
	}()
	return x.guard.Evaluate(p, FromGate(q)), nil
}

func note(ctx *gate.Context, f gate.Finding) {
	if ctx.Finding != nil {
		*ctx.Finding = f
	}
}
