// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package envelope seals sensor batches: Ed25519 over the exact body bytes,
// chained by the SHA-256 of the previous envelope (BK-N60, BK-N63).
package envelope

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"possessio/sensor/internal/strictjson"
)

// Kinds of envelope.
const (
	KindHeartbeat = "heartbeat"
	KindScan      = "scan"
	KindDiff      = "diff"
	KindLog       = "log"
	KindEvent     = "event"
)

var kinds = map[string]bool{KindHeartbeat: true, KindScan: true, KindDiff: true, KindLog: true, KindEvent: true}

// MaxWire is the largest envelope accepted (BK-N63).
const MaxWire = 4 << 20

// Refusal reasons.
const (
	ReasonTooLarge     = "too_large"
	ReasonMalformed    = "malformed"
	ReasonDuplicateKey = "duplicate_key"
	ReasonUnknownField = "unknown_field"
	ReasonTrailingData = "trailing_data"
	ReasonBadSignature = "bad_signature"
	ReasonBadVersion   = "bad_version"
	ReasonBadKind      = "bad_kind"
)

// Error carries a refusal reason.
type Error struct{ Reason string }

func (e *Error) Error() string { return "envelope: " + e.Reason }

func refuse(r string) error { return &Error{Reason: r} }

// Envelope is the signed body.
type Envelope struct {
	V       int                   `json:"v"`
	Sensor  string                `json:"sensor"`
	Seq     uint64                `json:"seq"`
	Prev    string                `json:"prev"`
	Time    string                `json:"time"`
	Kind    string                `json:"kind"`
	Restart bool                  `json:"restart,omitempty"`
	Payload strictjson.RawMessage `json:"payload"`
}

type wire struct {
	Body string `json:"body"`
	Sig  string `json:"sig"`
}

// Sealer produces the chain of one sensor. Not safe for concurrent use.
type Sealer struct {
	sensor  string
	key     ed25519.PrivateKey
	seq     uint64
	prev    string
	Restart bool // set on the first envelope of a chain that lost its state (BK-N65)
}

// NewSealer continues a chain after lastSeq whose last envelope hashed to prev.
func NewSealer(sensor string, key ed25519.PrivateKey, lastSeq uint64, prev string) *Sealer {
	return &Sealer{sensor: sensor, key: key, seq: lastSeq, prev: prev}
}

// Position returns the last sequence number and hash, to persist.
func (s *Sealer) Position() (uint64, string) { return s.seq, s.prev }

// Seal signs payload as the next envelope.
func (s *Sealer) Seal(kind string, payload interface{}, now time.Time) ([]byte, error) {
	p, err := strictjson.Marshal(payload)
	if err != nil {
		return nil, err
	}
	e := Envelope{V: 1, Sensor: s.sensor, Seq: s.seq + 1, Prev: s.prev, Time: now.UTC().Format(time.RFC3339), Kind: kind, Restart: s.Restart, Payload: p}
	body, err := strictjson.Marshal(e)
	if err != nil {
		return nil, err
	}
	w, err := strictjson.Marshal(wire{
		Body: base64.RawURLEncoding.EncodeToString(body),
		Sig:  base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, body)),
	})
	if err != nil {
		return nil, err
	}
	if len(w) > MaxWire {
		return nil, refuse(ReasonTooLarge)
	}
	s.seq, s.prev, s.Restart = e.Seq, Hash(w), false
	return w, nil
}

// Hash is the chain hash of a wire envelope.
func Hash(w []byte) string {
	h := sha256.Sum256(w)
	return hex.EncodeToString(h[:])
}

func mapErr(err error) error {
	switch {
	case errors.Is(err, strictjson.ErrDuplicateKey):
		return refuse(ReasonDuplicateKey)
	case errors.Is(err, strictjson.ErrUnknownField):
		return refuse(ReasonUnknownField)
	case errors.Is(err, strictjson.ErrTrailingData):
		return refuse(ReasonTrailingData)
	}
	return refuse(ReasonMalformed)
}

func split(w []byte) ([]byte, []byte, error) {
	if len(w) > MaxWire {
		return nil, nil, refuse(ReasonTooLarge)
	}
	var o wire
	if err := strictjson.Decode(w, &o); err != nil {
		return nil, nil, mapErr(err)
	}
	body, err1 := base64.RawURLEncoding.DecodeString(o.Body)
	sig, err2 := base64.RawURLEncoding.DecodeString(o.Sig)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, refuse(ReasonMalformed)
	}
	return body, sig, nil
}

func parseBody(body []byte) (Envelope, error) {
	var e Envelope
	if err := strictjson.Decode(body, &e); err != nil {
		return Envelope{}, mapErr(err)
	}
	if e.V != 1 {
		return Envelope{}, refuse(ReasonBadVersion)
	}
	if !kinds[e.Kind] {
		return Envelope{}, refuse(ReasonBadKind)
	}
	return e, nil
}

// SensorOf reads the claimed sensor id without trusting it, so the caller can
// pick the key. The claim means nothing until Open verifies it.
func SensorOf(w []byte) (string, error) {
	body, _, err := split(w)
	if err != nil {
		return "", err
	}
	e, err := parseBody(body)
	return e.Sensor, err
}

// Open verifies the signature over the exact body bytes, then parses them.
func Open(w []byte, pub ed25519.PublicKey) (Envelope, error) {
	body, sig, err := split(w)
	if err != nil {
		return Envelope{}, err
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, body, sig) {
		return Envelope{}, refuse(ReasonBadSignature)
	}
	return parseBody(body)
}
