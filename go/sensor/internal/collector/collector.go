// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package collector verifies sensor chains on a supported host (BK-N63..N65).
// Everything from a sensor is untrusted input (BK-N82).
package collector

import (
	"crypto/ed25519"
	"possessio/sensor/internal/strictjson"
	"sort"
	"sync"
	"time"

	"possessio/sensor/internal/envelope"
)

// Chain refusal reasons.
const (
	ReasonUnknownSensor = "unknown_sensor"
	ReasonReplay        = "replay"
	ReasonGap           = "gap"
	ReasonFork          = "fork"
)

// Alarms raised on accepted envelopes.
const (
	AlarmRestart = "restart"
	AlarmDropped = "dropped"
	AlarmGap     = "gap"
)

// SilenceHeartbeats is how many missed heartbeats raise silence (BK-N64).
const SilenceHeartbeats = 5

// Result of an accepted envelope.
type Result struct {
	Envelope envelope.Envelope
	Alarm    string
}

type chain struct {
	seq  uint64
	hash string
	seen time.Time
}

// Verifier holds the registered keys and chain positions.
type Verifier struct {
	mu     sync.Mutex
	keys   map[string]ed25519.PublicKey
	chains map[string]*chain
}

// NewVerifier returns an empty verifier.
func NewVerifier() *Verifier {
	return &Verifier{keys: map[string]ed25519.PublicKey{}, chains: map[string]*chain{}}
}

// Register adds a sensor key, as an operator does at enrollment (BK-N61).
func (v *Verifier) Register(sensor string, pub ed25519.PublicKey) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keys[sensor] = pub
}

func refuse(r string) error { return &envelope.Error{Reason: r} }

// Accept verifies w and advances the sensor's chain. A refused envelope never
// moves the chain; there is no silent resynchronization.
func (v *Verifier) Accept(w []byte, now time.Time) (Result, error) {
	id, err := envelope.SensorOf(w)
	if err != nil {
		return Result{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	pub, ok := v.keys[id]
	if !ok {
		return Result{}, refuse(ReasonUnknownSensor)
	}
	e, err := envelope.Open(w, pub)
	if err != nil {
		return Result{}, err
	}
	res := Result{Envelope: e}
	c := v.chains[id]
	switch {
	case e.Restart && e.Seq == 1 && e.Prev == "":
		if c != nil {
			res.Alarm = AlarmRestart
		}
	case c == nil:
		if e.Seq != 1 || e.Prev != "" {
			return Result{}, refuse(ReasonGap)
		}
	case e.Seq <= c.seq:
		return Result{}, refuse(ReasonReplay)
	case e.Seq > c.seq+1:
		// The spool may have dropped envelopes (BK-N24): accept, never silently.
		res.Alarm = AlarmGap
	case e.Prev != c.hash:
		return Result{}, refuse(ReasonFork)
	}
	if e.Kind == envelope.KindHeartbeat && res.Alarm == "" {
		var hb struct {
			Dropped int64 `json:"dropped"`
		}
		if strictjson.Lenient(e.Payload, &hb) == nil && hb.Dropped > 0 {
			res.Alarm = AlarmDropped
		}
	}
	v.chains[id] = &chain{seq: e.Seq, hash: envelope.Hash(w), seen: now}
	return res, nil
}

// Silent lists sensors that missed SilenceHeartbeats heartbeats.
func (v *Verifier) Silent(now time.Time, interval time.Duration) []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []string
	for id, c := range v.chains {
		if now.Sub(c.seen) > SilenceHeartbeats*interval {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// Head is the last accepted position of a chain.
type Head struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// Heads returns every chain's head, for the collector to persist.
func (v *Verifier) Heads() map[string]Head {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make(map[string]Head, len(v.chains))
	for id, c := range v.chains {
		out[id] = Head{Seq: c.seq, Hash: c.hash}
	}
	return out
}

// Restore loads persisted heads at start; heads of sensors no longer
// registered are dropped. now starts each silence clock.
func (v *Verifier) Restore(heads map[string]Head, now time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for id, h := range heads {
		if _, ok := v.keys[id]; ok && h.Seq > 0 && h.Hash != "" {
			v.chains[id] = &chain{seq: h.Seq, hash: h.Hash, seen: now}
		}
	}
}
