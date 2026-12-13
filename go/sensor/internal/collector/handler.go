// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package collector

import (
	"errors"
	"io"
	"net/http"
	"time"

	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/strictjson"
)

// Sink receives what the handler accepted or refused.
type Sink interface {
	Accepted(Result)
	Refused(error)
}

// Refusal is what the sink gets for a refused envelope: the sensor id the
// envelope claims, never verified (empty when unreadable), and the cause.
type Refusal struct {
	Claimed string
	Err     error
}

func (r *Refusal) Error() string { return r.Err.Error() }

// Unwrap keeps the envelope.Error reason reachable with errors.As.
func (r *Refusal) Unwrap() error { return r.Err }

// Handler accepts envelopes by POST. 200 means accepted; 422 means this
// envelope is refused for good and the sensor should drop it (BK-N63).
func Handler(v *Verifier, sink Sink) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, envelope.MaxWire+1))
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		res, err := v.Accept(body, time.Now())
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			claimed, _ := envelope.SensorOf(body) // só rótulo para agrupar; nunca autentica
			sink.Refused(&Refusal{Claimed: claimed, Err: err})
			reason := "malformed"
			var e *envelope.Error
			if errors.As(err, &e) {
				reason = e.Reason
			}
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = strictjson.Encode(w, map[string]string{"reason": reason}) // o sensor reenvia se não ler a resposta
			return
		}
		sink.Accepted(res)
		_ = strictjson.Encode(w, map[string]uint64{"ack": res.Envelope.Seq}) // sem ack lido, o sensor reenvia
	})
}
