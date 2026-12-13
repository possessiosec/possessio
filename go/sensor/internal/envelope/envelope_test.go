// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestSealOpenRoundTripAndChain(t *testing.T) {
	pub, priv := keys(t)
	s := NewSealer("sensor-a", priv, 0, "")
	w1, err := s.Seal(KindHeartbeat, map[string]int{"dropped": 0}, t0)
	if err != nil {
		t.Fatal(err)
	}
	w2, _ := s.Seal(KindScan, map[string]string{"root": "ab"}, t0)
	e1, err := Open(w1, pub)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := Open(w2, pub)
	if err != nil {
		t.Fatal(err)
	}
	if e1.Seq != 1 || e1.Prev != "" || e2.Seq != 2 || e2.Prev != Hash(w1) || e2.Kind != KindScan || e1.Sensor != "sensor-a" {
		t.Fatalf("bad chain: %+v %+v", e1, e2)
	}
}

// NT-09 (BK-N60): one byte altered.
func TestNT09AlteredByteRefused(t *testing.T) {
	pub, priv := keys(t)
	w, _ := NewSealer("s", priv, 0, "").Seal(KindLog, []string{"line"}, t0)
	var outer struct{ Body, Sig string }
	parseOuter(t, w, &outer)
	body, _ := base64.RawURLEncoding.DecodeString(outer.Body)
	body = bytes.Replace(body, []byte(`"log"`), []byte(`"lof"`), 1)
	forged := []byte(`{"body":"` + base64.RawURLEncoding.EncodeToString(body) + `","sig":"` + outer.Sig + `"}`)
	if _, err := Open(forged, pub); err == nil || !strings.Contains(err.Error(), ReasonBadSignature) {
		t.Fatalf("got %v", err)
	}
	other, _ := keys(t)
	if _, err := Open(w, other); err == nil || !strings.Contains(err.Error(), ReasonBadSignature) {
		t.Fatalf("other key: %v", err)
	}
}

// NT-10 (BK-N63): strict parsing before the signature.
func TestNT10StrictParsing(t *testing.T) {
	pub, _ := keys(t)
	cases := map[string][]byte{
		ReasonDuplicateKey: []byte(`{"body":"a","body":"b","sig":"c"}`),
		ReasonUnknownField: []byte(`{"body":"a","sig":"c","x":1}`),
		ReasonTrailingData: []byte(`{"body":"a","sig":"c"} {}`),
		ReasonTooLarge:     append([]byte(`{"body":"`), append(bytes.Repeat([]byte("A"), 5<<20), []byte(`","sig":"c"}`)...)...),
		ReasonMalformed:    []byte(`{"body":`),
	}
	for want, w := range cases {
		_, err := Open(w, pub)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

func TestInnerBodyIsStrictToo(t *testing.T) {
	pub, priv := keys(t)
	body := []byte(`{"v":1,"sensor":"s","seq":1,"prev":"","time":"2026-11-28T12:00:00Z","kind":"log","payload":{"a":1,"a":2}}`)
	sig := ed25519.Sign(priv, body)
	w := []byte(`{"body":"` + base64.RawURLEncoding.EncodeToString(body) + `","sig":"` + base64.RawURLEncoding.EncodeToString(sig) + `"}`)
	if _, err := Open(w, pub); err == nil || !strings.Contains(err.Error(), ReasonDuplicateKey) {
		t.Fatalf("got %v", err)
	}
}

func TestRestartFlagOnFreshChain(t *testing.T) {
	pub, priv := keys(t)
	s := NewSealer("s", priv, 0, "")
	s.Restart = true
	w, _ := s.Seal(KindHeartbeat, nil, t0)
	w2, _ := s.Seal(KindHeartbeat, nil, t0)
	e, _ := Open(w, pub)
	e2, _ := Open(w2, pub)
	if !e.Restart || e2.Restart {
		t.Fatal("restart flag must be on the first envelope only")
	}
}
