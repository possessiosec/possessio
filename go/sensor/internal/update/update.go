// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package update verifies a signed update manifest and stages the binary
// (BK-N70, BK-N71). The service manager swaps and restarts; any failure keeps
// the running version.
package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"possessio/sensor/internal/strictjson"
)

// Manifest names one release for one platform.
type Manifest struct {
	Version string `json:"version"`
	Tier    string `json:"tier"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
}

// Running describes this sensor.
type Running struct{ Version, Tier, OS, Arch string }

// Error carries a refusal reason.
type Error struct{ Reason string }

func (e *Error) Error() string { return "update: " + e.Reason }

func refuse(r string) error { return &Error{r} }

type wire struct {
	Body string `json:"body"`
	Sig  string `json:"sig"`
}

// Sign is used by the release pipeline and by tests.
func Sign(m Manifest, key ed25519.PrivateKey) ([]byte, error) {
	body, err := strictjson.Marshal(m)
	if err != nil {
		return nil, err
	}
	return strictjson.Marshal(wire{base64.RawURLEncoding.EncodeToString(body), base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, body))})
}

// Verify checks signature, platform and strictly newer version.
func Verify(w []byte, channel ed25519.PublicKey, self Running) (Manifest, error) {
	if len(w) > 64<<10 {
		return Manifest{}, refuse("too_large")
	}
	var o wire
	if strictjson.Decode(w, &o) != nil {
		return Manifest{}, refuse("malformed")
	}
	body, e1 := base64.RawURLEncoding.DecodeString(o.Body)
	sig, e2 := base64.RawURLEncoding.DecodeString(o.Sig)
	if e1 != nil || e2 != nil {
		return Manifest{}, refuse("malformed")
	}
	if len(channel) != ed25519.PublicKeySize || !ed25519.Verify(channel, body, sig) {
		return Manifest{}, refuse("bad_signature")
	}
	var m Manifest
	if strictjson.Decode(body, &m) != nil {
		return Manifest{}, refuse("malformed")
	}
	switch {
	case parse(m.Version) == nil:
		return Manifest{}, refuse("bad_version")
	case m.Tier != self.Tier:
		return Manifest{}, refuse("tier_mismatch")
	case m.OS != self.OS:
		return Manifest{}, refuse("os_mismatch")
	case m.Arch != self.Arch:
		return Manifest{}, refuse("arch_mismatch")
	case !newer(m.Version, self.Version):
		return Manifest{}, refuse("not_newer")
	case len(m.SHA256) != 64:
		return Manifest{}, refuse("malformed")
	}
	return m, nil
}

func parse(v string) []int {
	p := strings.Split(v, ".")
	if len(p) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, s := range p {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || (len(s) > 1 && s[0] == '0') {
			return nil
		}
		out[i] = n
	}
	return out
}

func newer(a, b string) bool {
	x, y := parse(a), parse(b)
	if x == nil || y == nil {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

// writeExecutable cria path só para o dono (0600), grava, dá o bit x pelo próprio descritor (0750: dono e
// grupo do serviço executam, ninguém mais lê) e força para o disco antes de fechar.
func writeExecutable(path string, b []byte) error {
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(0o750)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Stage writes the binary into dir only when it hashes to the manifest.
func Stage(dir string, m Manifest, bin []byte) (string, error) {
	h := sha256.Sum256(bin)
	want, err := hex.DecodeString(m.SHA256)
	if err != nil || subtle.ConstantTimeCompare(h[:], want) != 1 {
		return "", refuse("hash_mismatch")
	}
	name := "possessio-sensor-" + m.Version + ".staged"
	if filepath.Base(name) != name || strings.Contains(m.Version, "..") {
		return "", refuse("bad_version") // a versão vira nome de arquivo: nada de diretório nela
	}
	p := filepath.Join(dir, name)
	tmp := p + ".tmp"
	if err := writeExecutable(tmp, bin); err != nil {
		_ = os.Remove(tmp) // limpeza; o erro que importa é o da escrita
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp) // limpeza; o erro que importa é o do rename
		return "", err
	}
	return p, nil
}
