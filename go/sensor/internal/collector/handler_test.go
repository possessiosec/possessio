// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package collector

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"possessio/sensor/internal/envelope"
)

type rec struct {
	ok   int
	errs int
}

func (r *rec) Accepted(Result) { r.ok++ }
func (r *rec) Refused(error)   { r.errs++ }

func TestHandlerAnswers(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v := NewVerifier()
	v.Register("s1", pub)
	r := &rec{}
	h := Handler(v, r)
	s := envelope.NewSealer("s1", priv, 0, "")
	w, _ := s.Seal(envelope.KindHeartbeat, nil, t0)
	post := func(b []byte, method string) int {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(method, "/v1/envelopes", bytes.NewReader(b)))
		return rr.Code
	}
	if c := post(w, http.MethodPost); c != 200 {
		t.Fatalf("good: %d", c)
	}
	if c := post(w, http.MethodPost); c != http.StatusUnprocessableEntity {
		t.Fatalf("replay: %d", c)
	}
	if c := post(w, http.MethodGet); c != http.StatusMethodNotAllowed {
		t.Fatalf("get: %d", c)
	}
	if c := post(bytes.Repeat([]byte("a"), envelope.MaxWire+10), http.MethodPost); c != http.StatusUnprocessableEntity && c != http.StatusRequestEntityTooLarge {
		t.Fatalf("big: %d", c)
	}
	if r.ok != 1 || r.errs < 2 {
		t.Fatalf("ok %d errs %d", r.ok, r.errs)
	}
}

type keep struct{ errs []error }

func (k *keep) Accepted(Result)   {}
func (k *keep) Refused(err error) { k.errs = append(k.errs, err) }

// The console groups refusals by server: the refusal carries the sensor id the
// envelope claims, unverified, and keeps the reason reachable (ST-372).
func TestRefusalNamesClaimedSensor(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	k := &keep{}
	h := Handler(NewVerifier(), k)
	w, _ := envelope.NewSealer("ghost", priv, 0, "").Seal(envelope.KindHeartbeat, nil, t0)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/envelopes", bytes.NewReader(w)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/envelopes", bytes.NewReader([]byte("junk"))))
	if len(k.errs) != 2 {
		t.Fatalf("errs %v", k.errs)
	}
	var r *Refusal
	if !errors.As(k.errs[0], &r) || r.Claimed != "ghost" {
		t.Fatalf("first: %#v", k.errs[0])
	}
	var e *envelope.Error
	if !errors.As(k.errs[0], &e) || e.Reason != ReasonUnknownSensor {
		t.Fatalf("reason lost: %v", k.errs[0])
	}
	if !errors.As(k.errs[1], &r) || r.Claimed != "" {
		t.Fatalf("junk must claim nobody: %#v", k.errs[1])
	}
}
