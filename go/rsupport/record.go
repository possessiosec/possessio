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
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// Event is one line of the live tab (BK-RSUP08): a command, a piece of
// output, an exit, a request, a decision or a session step.
type Event struct {
	Seq  int64     `json:"seq"`
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`
	Ch   int       `json:"ch,omitempty"` // which SSH channel (several commands may run at once)
	Text string    `json:"text"`
}

const (
	maxEventText = 2048 // the live tab shows a slice; the recording has everything
	ringSize     = 4000
)

// Recorder writes the session's asciicast v2 file and keeps the live ring.
// A write that fails is returned to the caller, which then does not run the
// command (or kills it): nothing runs unrecorded (BK-RSUP07).
type Recorder struct {
	mu     sync.Mutex
	f      *os.File
	start  time.Time
	now    func() time.Time
	seq    int64
	ring   []Event
	failed error
	path   string
	notify chan struct{}
}

// failWrite lets tests make the disk fail.
var failWrite atomic.Pointer[func() error]

// NewRecorder creates path (0600, must not exist) with the asciicast header.
func NewRecorder(path, title string, now func() time.Time) (*Recorder, error) {
	f, err := openIn(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	r := &Recorder{f: f, start: now(), now: now, path: path, notify: make(chan struct{})}
	hdr, _ := json.Marshal(map[string]any{"version": 2, "width": 160, "height": 48, "timestamp": r.start.Unix(), "title": title,
		"env": map[string]string{"TERM": "xterm-256color"}})
	if _, err := f.Write(append(hdr, '\n')); err != nil {
		_ = f.Close()
		return nil, err
	}
	return r, f.Sync()
}

// Path is the recording's file.
func (r *Recorder) Path() string { return r.path }

// Mark records a command or a session step and syncs it to disk before it
// returns: the caller runs the command only when this succeeds.
func (r *Recorder) Mark(kind string, ch int, text string) error {
	return r.write(kind, ch, text, "m", true)
}

// Output records bytes a command wrote (o) or support typed (i).
func (r *Recorder) Output(ch int, b []byte) error { return r.write("out", ch, string(b), "o", false) }

// Input records what support typed into an interactive shell.
func (r *Recorder) Input(ch int, b []byte) error { return r.write("in", ch, string(b), "i", false) }

func (r *Recorder) write(kind string, ch int, text, code string, sync bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed != nil {
		return r.failed
	}
	now := r.now()
	cast := text
	if code == "m" {
		cast = kind + ": " + text
	}
	line, _ := json.Marshal([]any{now.Sub(r.start).Seconds(), code, cast})
	var err error
	if f := failWrite.Load(); f != nil {
		err = (*f)()
	}
	if err == nil && r.f == nil {
		err = errors.New("recording closed")
	}
	if err == nil {
		_, err = r.f.Write(append(line, '\n'))
	}
	if err == nil && sync {
		err = r.f.Sync()
	}
	if err != nil {
		r.failed = err
		return err
	}
	r.seq++
	ev := Event{Seq: r.seq, At: now.UTC(), Kind: kind, Ch: ch, Text: clip(text)}
	if len(r.ring) >= ringSize {
		copy(r.ring, r.ring[1:])
		r.ring = r.ring[:len(r.ring)-1]
	}
	r.ring = append(r.ring, ev)
	close(r.notify)
	r.notify = make(chan struct{})
	return nil
}

// Since returns the events after seq and a channel closed at the next one.
func (r *Recorder) Since(seq int64) ([]Event, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Event
	for _, e := range r.ring {
		if e.Seq > seq {
			out = append(out, e)
		}
	}
	return out, r.notify
}

// Close syncs and closes the file, then signs its SHA-256 with key and writes
// <path>.sig (BK-RSUP09). It returns the hash.
func (r *Recorder) Close(key ed25519.PrivateKey) (string, error) {
	r.mu.Lock()
	f := r.f
	r.f = nil
	r.mu.Unlock()
	if f == nil {
		return "", errors.New("closed")
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		return "", err
	}
	return SignFile(r.path, key)
}

// SignFile writes <path>.sig with the file's SHA-256 and an Ed25519
// signature over "possessio-support/1/recording\n" + hex hash.
func SignFile(path string, key ed25519.PrivateKey) (string, error) {
	in, err := openIn(path, os.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(h, in)
	_ = in.Close()
	if err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	sig := ed25519.Sign(key, []byte(sigContext+sum))
	doc, _ := json.MarshalIndent(map[string]string{"schema": "possessio-support/1/recording-signature", "sha256": sum,
		"signature": base64.StdEncoding.EncodeToString(sig), "public_key": base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}, "", "  ")
	return sum, os.WriteFile(path+".sig", append(doc, '\n'), 0o600)
}

const sigContext = "possessio-support/1/recording\n"

// VerifyFile checks a recording against its .sig and the bridge's public key.
func VerifyFile(path string, pub ed25519.PublicKey) error {
	b, err := readIn(path + ".sig")
	if err != nil {
		return err
	}
	var d struct{ SHA256, Signature string }
	if err := json.Unmarshal(b, &d); err != nil {
		return err
	}
	in, err := openIn(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, in); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != d.SHA256 {
		return errors.New("recording changed after it was signed")
	}
	sig, err := base64.StdEncoding.DecodeString(d.Signature)
	if err != nil || !ed25519.Verify(pub, []byte(sigContext+d.SHA256), sig) {
		return errors.New("bad signature")
	}
	return nil
}

func clip(s string) string {
	if len(s) <= maxEventText {
		return strings.ToValidUTF8(s, "?")
	}
	cut := maxEventText
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.ToValidUTF8(s[:cut], "?") + "…"
}

// LoadPublicKey reads the bridge's recording key in authorized_keys form.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	b, err := readIn(path)
	if err != nil {
		return nil, err
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil, err
	}
	ck, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return nil, errors.New("not an ed25519 key")
	}
	ed, ok := ck.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an ed25519 key")
	}
	return ed, nil
}
