// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package l7 holds the layer 7 denial-of-service limits Envoy applies in front of the legacy backend (S-0029): token
// buckets per client address, per device certificate, per route class and per validated device, circuit breakers on
// the legacy cluster, and the overload manager. There is no cache: every counter is a token bucket inside Envoy.
//
// The limits come in two profiles, `normal` and `paranoia`, chosen by the posture of the signed bundle (S-0018,
// BK-O10). `paranoia` only tightens: Envoy always applies the normal limits, and the posture switches on a second,
// stricter set and lowers the breakers through one runtime layer that only the bundle applier writes.
package l7

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Posture is the protected application's posture from the signed bundle (BK-O10).
type Posture string

const (
	Normal   Posture = "normal"
	Paranoia Posture = "paranoia"
)

// ParsePosture accepts only the two exact words. The caller reads it from the verified bundle, never from a request.
func ParsePosture(s string) (Posture, error) {
	switch Posture(s) {
	case Normal, Paranoia:
		return Posture(s), nil
	}
	return "", fmt.Errorf("posture %q: must be %q or %q", s, Normal, Paranoia)
}

// Bucket is a token bucket: Burst tokens at most, PerSecond tokens added every second.
type Bucket struct {
	Burst     uint32
	PerSecond uint32
}

// Breakers are the Envoy circuit breaker thresholds of the legacy cluster (default priority).
type Breakers struct {
	MaxConnections     uint32
	MaxPendingRequests uint32
	MaxRequests        uint32
	MaxRetries         uint32
}

// Profile is one set of limits.
type Profile struct {
	Listener  Bucket   // every request through this Envoy (the floor that holds whatever the keys are)
	PerIP     Bucket   // per client address, before the WAF and the gate
	PerCert   Bucket   // per device certificate validated in the TLS handshake, before the WAF and the gate
	Sensitive Bucket   // per client address on routes of class "sensitive" (login, token, enrollment)
	Unknown   Bucket   // per client address on the catch-all route (paths the deployment did not declare)
	PerDevice Bucket   // per device the gate validated (device id, DPoP jkt or certificate), after the gate
	Backend   Breakers // concurrency ceiling of the legacy cluster; overflow is 503 with Retry-After
}

// Reference returns the reference values (spec/suite/l7-dos.md §4). They are a starting point measured in the lab,
// not a promise: a deployment sizes them from its own traffic and keeps paranoia at or below normal.
func Reference(p Posture) Profile {
	if p == Paranoia {
		return Profile{
			Listener:  Bucket{Burst: 4000, PerSecond: 2000},
			PerIP:     Bucket{Burst: 60, PerSecond: 30},
			PerCert:   Bucket{Burst: 20, PerSecond: 10},
			Sensitive: Bucket{Burst: 3, PerSecond: 1},
			Unknown:   Bucket{Burst: 10, PerSecond: 1},
			PerDevice: Bucket{Burst: 20, PerSecond: 10},
			Backend:   Breakers{MaxConnections: 512, MaxPendingRequests: 64, MaxRequests: 512, MaxRetries: 0},
		}
	}
	return Profile{
		Listener:  Bucket{Burst: 8000, PerSecond: 4000},
		PerIP:     Bucket{Burst: 200, PerSecond: 100},
		PerCert:   Bucket{Burst: 40, PerSecond: 20},
		Sensitive: Bucket{Burst: 10, PerSecond: 5},
		Unknown:   Bucket{Burst: 20, PerSecond: 2},
		PerDevice: Bucket{Burst: 40, PerSecond: 20},
		Backend:   Breakers{MaxConnections: 1024, MaxPendingRequests: 256, MaxRequests: 1024, MaxRetries: 3},
	}
}

type namedBucket struct {
	name string
	b    Bucket
}

func (p Profile) buckets() []namedBucket {
	return []namedBucket{{"Listener", p.Listener}, {"PerIP", p.PerIP}, {"PerCert", p.PerCert},
		{"Sensitive", p.Sensitive}, {"Unknown", p.Unknown}, {"PerDevice", p.PerDevice}}
}

func (p Profile) breakers() []struct {
	name string
	v    uint32
} {
	return []struct {
		name string
		v    uint32
	}{{"Backend.MaxConnections", p.Backend.MaxConnections}, {"Backend.MaxPendingRequests", p.Backend.MaxPendingRequests},
		{"Backend.MaxRequests", p.Backend.MaxRequests}, {"Backend.MaxRetries", p.Backend.MaxRetries}}
}

// Validate refuses an empty bucket, a burst below the fill, a key bucket above the listener floor and a zero breaker
// (retries may be zero).
func (p Profile) Validate() error {
	for _, nb := range p.buckets() {
		if nb.b.PerSecond == 0 {
			return fmt.Errorf("%s: PerSecond must be positive", nb.name)
		}
		if nb.b.Burst < nb.b.PerSecond {
			return fmt.Errorf("%s: Burst %d below PerSecond %d", nb.name, nb.b.Burst, nb.b.PerSecond)
		}
		if nb.name != "Listener" && (nb.b.Burst > p.Listener.Burst || nb.b.PerSecond > p.Listener.PerSecond) {
			return fmt.Errorf("%s: above the listener floor", nb.name)
		}
	}
	for _, b := range p.breakers() {
		if b.v == 0 && b.name != "Backend.MaxRetries" {
			return fmt.Errorf("%s must be positive", b.name)
		}
	}
	return nil
}

// CheckTightens returns an error naming the first field where paranoia is looser than normal (BK-L7-21).
func CheckTightens(normal, paranoia Profile) error {
	if err := normal.Validate(); err != nil {
		return fmt.Errorf("normal: %w", err)
	}
	if err := paranoia.Validate(); err != nil {
		return fmt.Errorf("paranoia: %w", err)
	}
	nb, pb := normal.buckets(), paranoia.buckets()
	for i := range nb {
		if pb[i].b.Burst > nb[i].b.Burst || pb[i].b.PerSecond > nb[i].b.PerSecond {
			return fmt.Errorf("paranoia %s %+v is looser than normal %+v", nb[i].name, pb[i].b, nb[i].b)
		}
	}
	nr, pr := normal.breakers(), paranoia.breakers()
	for i := range nr {
		if pr[i].v > nr[i].v {
			return fmt.Errorf("paranoia %s %d is looser than normal %d", nr[i].name, pr[i].v, nr[i].v)
		}
	}
	return nil
}

// Runtime keys. NormalKey switches the normal filters and is never written by this package: its default (100 %) is
// in the static configuration, and a runtime layer holding it is refused by CheckRuntimeLayer.
const (
	NormalKey   = "possessio.l7.normal"
	ParanoiaKey = "possessio.l7.paranoia"
	// BackendCluster is the name of the legacy cluster in the Envoy configuration.
	BackendCluster = "backend"
)

func breakerKey(field string) string {
	return "circuit_breakers." + BackendCluster + ".default." + field
}

// Runtime returns the runtime layer for the posture: the paranoia filters off (normal) or on with the lowered
// breakers (paranoia). The paranoia profile must tighten the reference normal profile.
func Runtime(p Posture, paranoia Profile) (map[string]string, error) {
	if _, err := ParsePosture(string(p)); err != nil {
		return nil, err
	}
	if err := CheckTightens(Reference(Normal), paranoia); err != nil {
		return nil, err
	}
	if p == Normal {
		return map[string]string{ParanoiaKey: "0"}, nil
	}
	b := paranoia.Backend
	return map[string]string{
		ParanoiaKey:                        "100",
		breakerKey("max_connections"):      itoa(b.MaxConnections),
		breakerKey("max_pending_requests"): itoa(b.MaxPendingRequests),
		breakerKey("max_requests"):         itoa(b.MaxRequests),
		breakerKey("max_retries"):          itoa(b.MaxRetries),
	}, nil
}

// CheckRuntimeLayer refuses a layer that writes the normal key or anything outside the keys this package owns.
func CheckRuntimeLayer(layer map[string]string) error {
	for k := range layer {
		switch {
		case k == ParanoiaKey, strings.HasPrefix(k, "circuit_breakers."+BackendCluster+".default."):
		default:
			return fmt.Errorf("runtime key %q is not owned by the posture layer", k)
		}
	}
	return nil
}

// Modes of the runtime layer (BK-L7-22): Envoy runs as another user and reads the layer through the group shared
// with the writer; nobody else reads it and the group never writes it.
const (
	RuntimeDirMode  fs.FileMode = 0o750
	RuntimeFileMode fs.FileMode = 0o640
)

// RuntimeOptions tunes WriteRuntimeWith. GID is the group shared with Envoy; -1 takes the group of the runtime root,
// which the installer creates with that group and the setgid bit.
type RuntimeOptions struct {
	GID int
}

// WriteRuntime writes the posture layer with the group of the runtime root (WriteRuntimeWith, GID -1).
func WriteRuntime(root string, p Posture, paranoia Profile) error {
	return WriteRuntimeWith(root, p, paranoia, RuntimeOptions{GID: -1})
}

// WriteRuntimeWith writes the posture layer as an Envoy disk layer under root and swaps root/current to it
// atomically (Envoy watches the symlink: `disk_layer { symlink_root: <root>/current, subdirectory: envoy }`).
// Folders are RuntimeDirMode and files RuntimeFileMode whatever the umask, every entry belongs to the shared group,
// and every file is written to a temporary name in its own folder and renamed. Everything goes through os.Root, so
// nothing is created outside root. A failure before the swap leaves the current layer in place. The previous version
// is kept for one swap, older ones are removed.
func WriteRuntimeWith(root string, p Posture, paranoia Profile, o RuntimeOptions) error {
	layer, err := Runtime(p, paranoia)
	if err != nil {
		return err
	}
	if err := CheckRuntimeLayer(layer); err != nil {
		return err
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	gid := o.GID
	if gid < 0 {
		if gid, err = groupOf(r, "."); err != nil {
			return err
		}
	}
	name := "v-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := writeLayer(r, name, layer, gid); err != nil {
		_ = r.RemoveAll(name)
		return err
	}
	prev, _ := r.Readlink("current")
	tmp := ".current-" + name
	if err := r.Symlink(name, tmp); err != nil {
		_ = r.RemoveAll(name)
		return err
	}
	if err := r.Lchown(tmp, -1, gid); err != nil {
		_ = r.Remove(tmp)
		_ = r.RemoveAll(name)
		return err
	}
	if err := r.Rename(tmp, "current"); err != nil {
		_ = r.Remove(tmp)
		_ = r.RemoveAll(name)
		return err
	}
	entries, err := fs.ReadDir(r.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, "v-") && n != name && n != prev {
			if err := r.RemoveAll(n); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeLayer creates the version folder and its files under r, each with its mode set after creation (the umask
// only ever removes bits) and the shared group.
func writeLayer(r *os.Root, name string, layer map[string]string, gid int) error {
	mkdir := func(d string) error {
		if err := r.Mkdir(d, RuntimeDirMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := r.Chmod(d, RuntimeDirMode); err != nil {
			return err
		}
		return r.Lchown(d, -1, gid)
	}
	if err := mkdir(name); err != nil {
		return err
	}
	keys := make([]string, 0, len(layer))
	for k := range layer {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts := append([]string{name, "envoy"}, strings.Split(k, ".")...)
		for i := 2; i < len(parts); i++ {
			if err := mkdir(path.Join(parts[:i]...)); err != nil {
				return err
			}
		}
		dir, base := path.Join(parts[:len(parts)-1]...), parts[len(parts)-1]
		tmp := path.Join(dir, "."+base+".tmp")
		f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, RuntimeFileMode)
		if err != nil {
			return err
		}
		_, werr := f.WriteString(layer[k])
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr == nil {
			werr = r.Chmod(tmp, RuntimeFileMode)
		}
		if werr == nil {
			werr = r.Lchown(tmp, -1, gid)
		}
		if werr == nil {
			werr = r.Rename(tmp, path.Join(dir, base))
		}
		if werr != nil {
			_ = r.Remove(tmp)
			return werr
		}
	}
	return nil
}

func itoa(v uint32) string { return strconv.FormatUint(uint64(v), 10) }

// errMissing is returned by ReplaceBlocks for an unterminated block.
var errMissing = errors.New("unterminated possessio-l7 block")
